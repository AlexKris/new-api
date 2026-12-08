package service

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/QuantumNous/new-api/types"
	"github.com/bytedance/gopkg/util/gopool"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const wssModel = "wss-realtime-fixture"
const wssQuota = 1000000
const wssUserGroup = "default"
const wssUsingGroup = "team-backend"

// setupWssBilling builds an isolated SQLite billing fixture for a Realtime
// session. The user group has a special ratio for the using group so the
// settlement proves which ratio the streaming reservations and the final
// settlement agree on.
func setupWssBilling(t *testing.T, groupRatio float64) (*gin.Context, *relaycommon.RelayInfo) {
	t.Helper()
	originalDB, originalLogDB := model.DB, model.LOG_DB
	originalRedis, originalBatch, originalExport, originalConsume := common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled
	originalMainType, originalLogType := common.MainDatabaseType(), common.LogDatabaseType()
	originalQuotaRemindThreshold := common.QuotaRemindThreshold
	modelRatio, completionRatio := ratio_setting.ModelRatio2JSONString(), ratio_setting.CompletionRatio2JSONString()
	audioRatio, audioCompletionRatio := ratio_setting.AudioRatio2JSONString(), ratio_setting.AudioCompletionRatio2JSONString()
	groupRatios, groupGroupRatios := ratio_setting.GroupRatio2JSONString(), ratio_setting.GroupGroupRatio2JSONString()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	model.DB, model.LOG_DB = db, db
	common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled = false, false, false, true
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	common.QuotaRemindThreshold = -1
	// 常驻任务（如通知限流清理）一旦启动就不会退出，只等本用例发起的异步写入结束
	idleWorkers := gopool.WorkerCount()
	t.Cleanup(func() {
		require.Eventually(t, func() bool { return gopool.WorkerCount() <= idleWorkers }, 5*time.Second, time.Millisecond)
		model.DB, model.LOG_DB = originalDB, originalLogDB
		common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled = originalRedis, originalBatch, originalExport, originalConsume
		common.SetDatabaseTypes(originalMainType, originalLogType)
		common.QuotaRemindThreshold = originalQuotaRemindThreshold
		require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(modelRatio))
		require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(completionRatio))
		require.NoError(t, ratio_setting.UpdateAudioRatioByJSONString(audioRatio))
		require.NoError(t, ratio_setting.UpdateAudioCompletionRatioByJSONString(audioCompletionRatio))
		require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(groupRatios))
		require.NoError(t, ratio_setting.UpdateGroupGroupRatioByJSONString(groupGroupRatios))
		require.NoError(t, sqlDB.Close())
	})
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.Token{}, &model.Channel{}, &model.Log{}, &model.Option{},
		&model.SubscriptionPlan{}, &model.UserSubscription{}, &model.SubscriptionPreConsumeRecord{}))
	require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(`{"`+wssModel+`":1}`))
	require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(`{"`+wssModel+`":2}`))
	require.NoError(t, ratio_setting.UpdateAudioRatioByJSONString(`{"`+wssModel+`":3}`))
	require.NoError(t, ratio_setting.UpdateAudioCompletionRatioByJSONString(`{"`+wssModel+`":4}`))
	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"`+wssUserGroup+`":1,"`+wssUsingGroup+`":2}`))
	special := strconv.FormatFloat(groupRatio, 'f', -1, 64)
	require.NoError(t, ratio_setting.UpdateGroupGroupRatioByJSONString(`{"`+wssUserGroup+`":{"`+wssUsingGroup+`":`+special+`}}`))
	seedUser(t, 1, wssQuota)
	seedToken(t, 1, 1, "local-wss-fixture", wssQuota)
	seedChannel(t, 1)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v1/realtime?model="+wssModel, nil)
	ctx.Set("token_name", "test_token")
	common.SetContextKey(ctx, constant.ContextKeyDisablePayloadRetention, true)
	info := &relaycommon.RelayInfo{
		RequestId: t.Name(),
		UserId:    1, UserGroup: wssUserGroup, UsingGroup: wssUsingGroup,
		TokenId: 1, TokenKey: "local-wss-fixture",
		ChannelMeta:     &relaycommon.ChannelMeta{ChannelId: 1, UpstreamModelName: wssModel},
		OriginModelName: wssModel, IsStream: true, StartTime: time.Now(), UserQuota: wssQuota,
		UserSetting: dto.UserSetting{BillingPreference: "wallet_only"}, BillingSource: BillingSourceWallet, ForcePreConsume: true,
		PriceData: types.PriceData{ModelRatio: 1, CompletionRatio: 2, AudioRatio: 3, AudioCompletionRatio: 4, ModelPrice: -1,
			GroupRatioInfo: types.GroupRatioInfo{GroupRatio: groupRatio, GroupSpecialRatio: groupRatio, HasSpecialRatio: true}},
	}
	info.FirstResponseTime = info.StartTime
	return ctx, info
}

func seedWssFunding(t *testing.T, info *relaycommon.RelayInfo, source string, fundingQuota, tokenQuota int) {
	t.Helper()
	walletQuota := fundingQuota
	if source == BillingSourceSubscription {
		walletQuota = 0
		plan := model.SubscriptionPlan{Id: 1, Title: "local WSS plan", TotalAmount: int64(fundingQuota),
			DurationUnit: "day", DurationValue: 1, QuotaResetPeriod: model.SubscriptionResetNever}
		require.NoError(t, model.DB.Create(&plan).Error)
		sub := model.UserSubscription{Id: 1, UserId: 1, PlanId: 1, AmountTotal: int64(fundingQuota),
			Status: "active", StartTime: time.Now().Unix(), EndTime: time.Now().Add(time.Hour).Unix()}
		require.NoError(t, model.DB.Create(&sub).Error)
		model.InvalidateSubscriptionPlanCache(plan.Id)
		t.Cleanup(func() { model.InvalidateSubscriptionPlanCache(plan.Id) })
		info.UserSetting.BillingPreference = "subscription_only"
		info.BillingSource = BillingSourceSubscription
		info.SubscriptionId = sub.Id
		info.SubscriptionAmountTotal = sub.AmountTotal
		info.SubscriptionPlanId = plan.Id
		info.SubscriptionPlanTitle = plan.Title
	}
	require.NoError(t, model.DB.Model(&model.User{}).Where("id = ?", 1).Update("quota", walletQuota).Error)
	require.NoError(t, model.DB.Model(&model.Token{}).Where("id = ?", 1).Update("remain_quota", tokenQuota).Error)
	info.UserQuota = walletQuota
}

// Check the independently persisted funding and token ledgers after each step.
func assertWssAccounting(t *testing.T, source string, fundingTotal, tokenTotal, fundingDebit, tokenDebit int) {
	t.Helper()
	var user model.User
	var token model.Token
	require.NoError(t, model.DB.First(&user, 1).Error)
	require.NoError(t, model.DB.First(&token, 1).Error)
	if source == BillingSourceSubscription {
		var sub model.UserSubscription
		require.NoError(t, model.DB.First(&sub, 1).Error)
		assert.Zero(t, user.Quota, "subscription usage must not debit the empty wallet")
		assert.EqualValues(t, fundingDebit, sub.AmountUsed)
	} else {
		assert.Equal(t, fundingTotal-fundingDebit, user.Quota)
	}
	assert.Equal(t, tokenTotal-tokenDebit, token.RemainQuota)
	assert.Equal(t, tokenDebit, token.UsedQuota)
}

func assertWssFinalLog(t *testing.T, quota int, ratio float64) {
	t.Helper()
	var logs []model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).Find(&logs).Error)
	require.Len(t, logs, 1)
	assert.Equal(t, quota, logs[0].Quota)
	assert.Equal(t, wssUsingGroup, logs[0].Group)
	assert.Equal(t, 1, logs[0].TokenId)
	var other map[string]any
	require.NoError(t, common.UnmarshalJsonStr(logs[0].Other, &other))
	assert.Equal(t, ratio, other["group_ratio"])
	assert.Equal(t, ratio, other["user_group_ratio"])
	assert.Equal(t, true, other["ws"])
	var user model.User
	var channel model.Channel
	require.NoError(t, model.DB.First(&user, 1).Error)
	require.NoError(t, model.DB.First(&channel, 1).Error)
	assert.Equal(t, quota, user.UsedQuota)
	assert.EqualValues(t, quota, channel.UsedQuota)
}

func wssUsage() *dto.RealtimeUsage {
	return &dto.RealtimeUsage{TotalTokens: 20, InputTokens: 14, OutputTokens: 6,
		InputTokenDetails:  dto.InputTokenDetails{TextTokens: 11, AudioTokens: 3},
		OutputTokenDetails: dto.OutputTokenDetails{TextTokens: 2, AudioTokens: 4}}
}

func wssTextUsage(tokens int) *dto.RealtimeUsage {
	return &dto.RealtimeUsage{TotalTokens: tokens, InputTokens: tokens,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: tokens}}
}

func wssCombinedUsage(segments int) *dto.RealtimeUsage {
	return &dto.RealtimeUsage{TotalTokens: 20 * segments, InputTokens: 14 * segments, OutputTokens: 6 * segments,
		InputTokenDetails:  dto.InputTokenDetails{TextTokens: 11 * segments, AudioTokens: 3 * segments},
		OutputTokenDetails: dto.OutputTokenDetails{TextTokens: 2 * segments, AudioTokens: 4 * segments}}
}

func TestWssMultipleSegmentsReconcileFundingAndToken(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		for _, mode := range []string{"session", "legacy_initial_reservation", "legacy_no_reservation"} {
			t.Run(source+"/"+mode, func(t *testing.T) {
				ctx, info := setupWssBilling(t, 0.5)
				seedWssFunding(t, info, source, wssQuota, wssQuota)
				initial := 0
				if mode != "legacy_no_reservation" {
					initial = 80
					require.Nil(t, PreConsumeBilling(ctx, initial, info))
					if mode == "legacy_initial_reservation" {
						// A legacy caller retains the real pre-consumption metadata but no session.
						info.Billing = nil
					}
				}
				for segment := 1; segment <= 3; segment++ {
					require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
					reserved := max(initial, segment*36)
					assertWssAccounting(t, source, wssQuota, wssQuota, reserved, reserved)
				}
				PostWssConsumeQuota(ctx, info, wssModel, wssCombinedUsage(3), nil)
				assertWssAccounting(t, source, wssQuota, wssQuota, 108, 108)
				assertWssFinalLog(t, 108, 0.5)
			})
		}
	}
}

func TestWssPreConsumeRequiresOnlyNewDelta(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		t.Run(source, func(t *testing.T) {
			ctx, info := setupWssBilling(t, 0.5)
			seedWssFunding(t, info, source, 36, 36)
			require.Nil(t, PreConsumeBilling(ctx, 35, info))
			assertWssAccounting(t, source, 36, 36, 35, 35)
			// One remaining unit covers the extra usage beyond the existing reservation.
			require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
			assertWssAccounting(t, source, 36, 36, 36, 36)
			PostWssConsumeQuota(ctx, info, wssModel, wssUsage(), nil)
			assertWssAccounting(t, source, 36, 36, 36, 36)
			assertWssFinalLog(t, 36, 0.5)
		})
	}
}

type wssWriteFaults struct {
	enabled              atomic.Bool
	tokenFailures        atomic.Int32
	compensationFailures atomic.Int32
}

func installWssWriteFaults(t *testing.T, source string, failCompensation bool) *wssWriteFaults {
	t.Helper()
	faults := &wssWriteFaults{}
	faults.enabled.Store(true)
	fundingTable := "users"
	if source == BillingSourceSubscription {
		fundingTable = "user_subscriptions"
	}
	db := model.DB
	callbackName := "wss_billing_fault:" + t.Name()
	require.NoError(t, db.Callback().Update().Before("gorm:update").Register(callbackName, func(tx *gorm.DB) {
		if !faults.enabled.Load() {
			return
		}
		if tx.Statement.Table == "tokens" {
			faults.tokenFailures.Add(1)
			tx.AddError(errors.New("injected WSS token debit failure"))
		} else if failCompensation && tx.Statement.Table == fundingTable && faults.tokenFailures.Load() > 0 {
			faults.compensationFailures.Add(1)
			tx.AddError(errors.New("injected WSS funding compensation failure"))
		}
	}))
	t.Cleanup(func() {
		faults.enabled.Store(false)
		require.NoError(t, db.Callback().Update().Remove(callbackName))
	})
	return faults
}

func TestWssFailedSegmentPreservesReservationAndCanRetry(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		for _, withSession := range []bool{false, true} {
			for _, failure := range []string{"funding_insufficient", "token_insufficient", "token_write"} {
				mode := "legacy"
				if withSession {
					mode = "session"
				}
				t.Run(source+"/"+mode+"/"+failure, func(t *testing.T) {
					ctx, info := setupWssBilling(t, 0.5)
					fundingTotal, tokenTotal := 36, 36
					if failure == "funding_insufficient" {
						fundingTotal = 35
					}
					if failure == "token_insufficient" {
						tokenTotal = 35
					}
					seedWssFunding(t, info, source, fundingTotal, tokenTotal)
					if withSession {
						require.Nil(t, PreConsumeBilling(ctx, 35, info))
					}
					require.NoError(t, PreWssConsumeQuota(ctx, info, wssTextUsage(70)))
					var faults *wssWriteFaults
					if failure == "token_write" {
						faults = installWssWriteFaults(t, source, false)
					}
					require.Error(t, PreWssConsumeQuota(ctx, info, wssTextUsage(2)))
					assertWssAccounting(t, source, fundingTotal, tokenTotal, 35, 35)
					switch failure {
					case "funding_insufficient":
						if source == BillingSourceSubscription {
							require.NoError(t, model.DB.Model(&model.UserSubscription{}).Where("id = ?", 1).Update("amount_total", 36).Error)
						} else {
							require.NoError(t, model.DB.Model(&model.User{}).Where("id = ?", 1).Update("quota", 1).Error)
						}
						fundingTotal = 36
					case "token_insufficient":
						require.NoError(t, model.DB.Model(&model.Token{}).Where("id = ?", 1).Update("remain_quota", 1).Error)
						tokenTotal = 36
					case "token_write":
						assert.EqualValues(t, 1, faults.tokenFailures.Load())
						faults.enabled.Store(false)
					}
					// Replaying the rejected delta must not count it twice.
					require.NoError(t, PreWssConsumeQuota(ctx, info, wssTextUsage(2)))
					assertWssAccounting(t, source, fundingTotal, tokenTotal, 36, 36)
					PostWssConsumeQuota(ctx, info, wssModel, wssTextUsage(72), nil)
					assertWssAccounting(t, source, fundingTotal, tokenTotal, 36, 36)
					assertWssFinalLog(t, 36, 0.5)
				})
			}
		}
	}
}

func TestWssFailedCompensationRetainsFundingForSettlement(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		for _, finish := range []string{"settle", "retry_then_settle"} {
			t.Run(source+"/"+finish, func(t *testing.T) {
				ctx, info := setupWssBilling(t, 0.5)
				seedWssFunding(t, info, source, 36, 36)
				require.Nil(t, PreConsumeBilling(ctx, 35, info))
				require.NoError(t, PreWssConsumeQuota(ctx, info, wssTextUsage(70)))
				faults := installWssWriteFaults(t, source, true)
				require.ErrorContains(t, PreWssConsumeQuota(ctx, info, wssTextUsage(2)), "funding compensation failure")
				assertWssAccounting(t, source, 36, 36, 36, 35)
				assert.EqualValues(t, 1, faults.compensationFailures.Load())
				// A second failed token attempt must not debit the funding source again.
				require.Error(t, PreWssConsumeQuota(ctx, info, wssTextUsage(2)))
				assertWssAccounting(t, source, 36, 36, 36, 35)
				assert.EqualValues(t, 2, faults.tokenFailures.Load())
				assert.EqualValues(t, 1, faults.compensationFailures.Load())
				faults.enabled.Store(false)
				if finish == "retry_then_settle" {
					require.NoError(t, PreWssConsumeQuota(ctx, info, wssTextUsage(2)))
					assertWssAccounting(t, source, 36, 36, 36, 36)
				}
				PostWssConsumeQuota(ctx, info, wssModel, wssTextUsage(72), nil)
				assertWssAccounting(t, source, 36, 36, 36, 36)
				assertWssFinalLog(t, 36, 0.5)
			})
		}
	}
}

func TestWssFailedCompensationCanRefundFundingWithoutTokenCredit(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		t.Run(source, func(t *testing.T) {
			ctx, info := setupWssBilling(t, 0.5)
			idleWorkers := gopool.WorkerCount()
			seedWssFunding(t, info, source, 36, 36)
			faults := installWssWriteFaults(t, source, true)
			require.ErrorContains(t, PreWssConsumeQuota(ctx, info, wssUsage()), "funding compensation failure")
			assertWssAccounting(t, source, 36, 36, 36, 0)
			require.NotNil(t, info.Billing)
			require.True(t, info.Billing.NeedsRefund())
			faults.enabled.Store(false)
			info.Billing.Refund(ctx)
			info.Billing.Refund(ctx)
			require.Eventually(t, func() bool { return gopool.WorkerCount() <= idleWorkers }, 5*time.Second, time.Millisecond)
			assertWssAccounting(t, source, 36, 36, 0, 0)
			assert.False(t, info.Billing.NeedsRefund())
			var logs int64
			require.NoError(t, model.LOG_DB.Model(&model.Log{}).Count(&logs).Error)
			assert.Zero(t, logs)
		})
	}
}

func TestWssExplicitZeroRatioRefundsReservation(t *testing.T) {
	for _, source := range []string{BillingSourceWallet, BillingSourceSubscription} {
		t.Run(source, func(t *testing.T) {
			ctx, info := setupWssBilling(t, 0)
			seedWssFunding(t, info, source, 36, 36)
			require.Nil(t, PreConsumeBilling(ctx, 35, info))
			require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
			assertWssAccounting(t, source, 36, 36, 35, 35)
			PostWssConsumeQuota(ctx, info, wssModel, wssUsage(), nil)
			assertWssAccounting(t, source, 36, 36, 0, 0)
			assertWssFinalLog(t, 0, 0)
		})
	}
}

func TestWssTrustedWalletStillReservesActualStreamingUsage(t *testing.T) {
	ctx, info := setupWssBilling(t, 0.5)
	trustQuota := int(operation_setting.GetQuotaSetting().TrustQuotaUSD * common.QuotaPerUnit)
	require.Greater(t, trustQuota, 0)
	quota := trustQuota + 1000
	seedWssFunding(t, info, BillingSourceWallet, quota, quota)
	info.ForcePreConsume = false
	ctx.Set("token_quota", quota)
	require.Nil(t, PreConsumeBilling(ctx, 80, info))
	assertWssAccounting(t, BillingSourceWallet, quota, quota, 0, 0)
	for segment := 1; segment <= 2; segment++ {
		require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
		assertWssAccounting(t, BillingSourceWallet, quota, quota, segment*36, segment*36)
	}
	PostWssConsumeQuota(ctx, info, wssModel, wssCombinedUsage(2), nil)
	assertWssAccounting(t, BillingSourceWallet, quota, quota, 72, 72)
	assertWssFinalLog(t, 72, 0.5)
}

func TestWssFinalExpressionRemainsBillingAuthority(t *testing.T) {
	for _, test := range []struct {
		name  string
		expr  string
		quota int
	}{
		{name: "lower_final_price", expr: `tier("final", (p + c) * 3.6)`, quota: 18},
		{name: "free_final_price", expr: `tier("final", (p + c) * 0)`, quota: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, info := setupWssBilling(t, 0.5)
			info.TieredBillingSnapshot = makeSnapshot(test.expr, 0.5, 14, 6)
			require.Nil(t, PreConsumeBilling(ctx, 10, info))
			require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
			assertWssAccounting(t, BillingSourceWallet, wssQuota, wssQuota, 36, 36)
			PostWssConsumeQuota(ctx, info, wssModel, wssUsage(), nil)
			assertWssAccounting(t, BillingSourceWallet, wssQuota, wssQuota, test.quota, test.quota)
			assertWssFinalLog(t, test.quota, 0.5)
			var log model.Log
			require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).First(&log).Error)
			var other map[string]any
			require.NoError(t, common.UnmarshalJsonStr(log.Other, &other))
			assert.Equal(t, "tiered_expr", other["billing_mode"])
			assert.Equal(t, "final", other["matched_tier"])
		})
	}
}

func TestWssCumulativeQuotaOverflowCannotDebitOrCredit(t *testing.T) {
	ctx, info := setupWssBilling(t, 2)
	seedWssFunding(t, info, BillingSourceWallet, common.MaxQuota, common.MaxQuota)
	require.NoError(t, PreWssConsumeQuota(ctx, info, wssTextUsage(common.MaxQuota/2)))
	assertWssAccounting(t, BillingSourceWallet, common.MaxQuota, common.MaxQuota, common.MaxQuota-1, common.MaxQuota-1)
	// Replenishment during the connection makes the next delta affordable. The
	// cumulative int32 guard, rather than an insufficient-balance check, rejects it.
	require.NoError(t, model.DB.Model(&model.User{}).Where("id = ?", 1).Update("quota", 3).Error)
	require.NoError(t, model.DB.Model(&model.Token{}).Where("id = ?", 1).Update("remain_quota", 3).Error)
	require.Error(t, PreWssConsumeQuota(ctx, info, wssTextUsage(1)))
	assertWssAccounting(t, BillingSourceWallet, common.MaxQuota+2, common.MaxQuota+2, common.MaxQuota-1, common.MaxQuota-1)
	// Final usage still includes the upstream segment that failed reservation.
	// Saturating settlement may debit one remaining unit, never wrap negative.
	PostWssConsumeQuota(ctx, info, wssModel, wssTextUsage(common.MaxQuota/2+1), nil)
	assertWssAccounting(t, BillingSourceWallet, common.MaxQuota+2, common.MaxQuota+2, common.MaxQuota, common.MaxQuota)
	assertWssFinalLog(t, common.MaxQuota, 2)
	var log model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).First(&log).Error)
	var other map[string]any
	require.NoError(t, common.UnmarshalJsonStr(log.Other, &other))
	admin, ok := other["admin_info"].(map[string]any)
	require.True(t, ok)
	saturation, ok := admin["quota_saturation"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "overflow", saturation["kind"])
	assert.EqualValues(t, common.MaxQuota, saturation["clamped"])
}

func TestWssStreamingAndFinalSettlementChargeOnce(t *testing.T) {
	ctx, info := setupWssBilling(t, 0.5)
	require.Nil(t, PreConsumeBilling(ctx, 10, info))
	require.NoError(t, PreWssConsumeQuota(ctx, info, wssUsage()))
	usage := wssUsage()
	usage.TotalTokens, usage.InputTokens, usage.OutputTokens = 40, 28, 12
	usage.InputTokenDetails.TextTokens, usage.InputTokenDetails.AudioTokens = 22, 6
	usage.OutputTokenDetails.TextTokens, usage.OutputTokenDetails.AudioTokens = 4, 8
	PostWssConsumeQuota(ctx, info, wssModel, usage, nil)
	var user model.User
	var token model.Token
	require.NoError(t, model.DB.First(&user, 1).Error)
	require.NoError(t, model.DB.First(&token, 1).Error)
	var log model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).First(&log).Error)
	assert.Equal(t, wssQuota-72, user.Quota, "streaming pre-consumption must be included in the final settlement")
	assert.Equal(t, wssQuota-72, token.RemainQuota)
	assert.Equal(t, 72, log.Quota)
	assert.Equal(t, wssUsingGroup, log.Group)
}
