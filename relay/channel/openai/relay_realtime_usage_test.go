package openai

import (
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type realtimeReservationFailure struct {
	err   error
	calls []int
}

func (s *realtimeReservationFailure) Settle(int) error         { return nil }
func (s *realtimeReservationFailure) Refund(*gin.Context)      {}
func (s *realtimeReservationFailure) NeedsRefund() bool        { return false }
func (s *realtimeReservationFailure) GetPreConsumedQuota() int { return 0 }
func (s *realtimeReservationFailure) Reserve(int) error        { return s.err }
func (s *realtimeReservationFailure) ReserveBeforeSubmit(int) error {
	return s.err
}
func (s *realtimeReservationFailure) ReserveStreamingQuota(quota int) error {
	s.calls = append(s.calls, quota)
	return s.err
}

func TestPreConsumeRealtimeUsageFailureKeepsOneAuthoritativeFact(t *testing.T) {
	previousRatio, previousCompletion := ratio_setting.ModelRatio2JSONString(), ratio_setting.CompletionRatio2JSONString()
	require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(`{"realtime-transfer-fixture":1}`))
	require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(`{"realtime-transfer-fixture":1}`))
	t.Cleanup(func() {
		require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(previousRatio))
		require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(previousCompletion))
	})
	failure := errors.New("fixture reservation failed")
	billing := &realtimeReservationFailure{err: failure}
	info := &relaycommon.RelayInfo{OriginModelName: "realtime-transfer-fixture", UserGroup: "default", UsingGroup: "default", Billing: billing}
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v1/realtime", nil)
	total := &dto.RealtimeUsage{TotalTokens: 10, InputTokens: 4, OutputTokens: 6,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: 4}, OutputTokenDetails: dto.OutputTokenDetails{TextTokens: 6}}
	segment := &dto.RealtimeUsage{TotalTokens: 7, InputTokens: 4, OutputTokens: 3,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: 4}, OutputTokenDetails: dto.OutputTokenDetails{TextTokens: 3}}
	estimate := &dto.RealtimeUsage{TotalTokens: 11, InputTokens: 11, InputTokenDetails: dto.InputTokenDetails{TextTokens: 11}}
	want := dto.RealtimeUsage{TotalTokens: 17, InputTokens: 8, OutputTokens: 9,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: 8}, OutputTokenDetails: dto.OutputTokenDetails{TextTokens: 9}}

	require.ErrorIs(t, preConsumeUsage(ctx, info, segment, total, estimate), failure)
	assert.Equal(t, want, *total, "a failed reservation still retains the observed upstream usage for final settlement")
	assert.Zero(t, *segment)
	assert.Zero(t, *estimate, "authoritative usage replaces the local estimate before billing can fail")
	assert.Equal(t, []int{7}, billing.calls, "billing receives the original segment rather than its cleared source")

	// The handler's shutdown path attempts both remaining provider and local
	// usage. Neither may reserve or aggregate this already transferred frame again.
	require.NoError(t, preConsumeUsage(ctx, info, segment, total, estimate))
	require.NoError(t, preConsumeUsage(ctx, info, estimate, total, nil))
	assert.Equal(t, want, *total)
	assert.Equal(t, []int{7}, billing.calls)
}

func TestPreConsumeRealtimeUsageZeroAuthoritativeClearsEstimate(t *testing.T) {
	billing := &realtimeReservationFailure{err: errors.New("must not reserve an empty frame")}
	info := &relaycommon.RelayInfo{Billing: billing}
	total := &dto.RealtimeUsage{TotalTokens: 3, InputTokens: 3}
	before := *total
	estimate := &dto.RealtimeUsage{TotalTokens: 5, InputTokens: 5}
	require.NoError(t, preConsumeUsage(nil, info, &dto.RealtimeUsage{}, total, estimate))
	assert.Equal(t, before, *total)
	assert.Zero(t, *estimate)
	assert.Empty(t, billing.calls)
}

func TestPreConsumeRealtimeUsageCounterBoundaries(t *testing.T) {
	counters := []struct {
		name  string
		field func(*dto.RealtimeUsage) *int
	}{
		{"total", func(u *dto.RealtimeUsage) *int { return &u.TotalTokens }},
		{"input", func(u *dto.RealtimeUsage) *int { return &u.InputTokens }},
		{"output", func(u *dto.RealtimeUsage) *int { return &u.OutputTokens }},
		{"input_cached", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.CachedTokens }},
		{"input_cached_creation", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.CachedCreationTokens }},
		{"input_cache_write", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.CacheWriteTokens }},
		{"input_text", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.TextTokens }},
		{"input_audio", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.AudioTokens }},
		{"input_image", func(u *dto.RealtimeUsage) *int { return &u.InputTokenDetails.ImageTokens }},
		{"output_text", func(u *dto.RealtimeUsage) *int { return &u.OutputTokenDetails.TextTokens }},
		{"output_audio", func(u *dto.RealtimeUsage) *int { return &u.OutputTokenDetails.AudioTokens }},
		{"output_image", func(u *dto.RealtimeUsage) *int { return &u.OutputTokenDetails.ImageTokens }},
		{"output_reasoning", func(u *dto.RealtimeUsage) *int { return &u.OutputTokenDetails.ReasoningTokens }},
	}
	for _, counter := range counters {
		t.Run(counter.name, func(t *testing.T) {
			info := &relaycommon.RelayInfo{UsePrice: true}
			total, segment := &dto.RealtimeUsage{}, &dto.RealtimeUsage{}
			*counter.field(total), *counter.field(segment) = math.MaxInt32-1, 1
			require.NoError(t, preConsumeUsage(nil, info, segment, total, nil))
			assert.Equal(t, math.MaxInt32, *counter.field(total))
			assert.Zero(t, *segment)
			assert.Nil(t, info.QuotaClamp)

			*counter.field(segment) = math.MaxInt
			err := preConsumeUsage(nil, info, segment, total, nil)
			var clamp *common.QuotaClamp
			require.ErrorAs(t, err, &clamp)
			assert.Equal(t, common.QuotaClampOverflow, clamp.Kind)
			assert.Same(t, clamp, info.QuotaClamp)
			assert.Equal(t, math.MaxInt32, *counter.field(total))
			assert.Zero(t, *segment)
			require.NoError(t, preConsumeUsage(nil, info, segment, total, nil))
			assert.Equal(t, math.MaxInt32, *counter.field(total))

			before := *total
			segment.TotalTokens = 1
			*counter.field(segment) = -1
			beforeSegment := *segment
			require.Error(t, preConsumeUsage(nil, info, segment, total, nil))
			assert.Equal(t, before, *total, "an invalid field cannot partially update other counters")
			assert.Equal(t, beforeSegment, *segment)
		})
	}
}

func TestPreConsumeRealtimeUsageOverflowKeepsRepresentableDetails(t *testing.T) {
	info := &relaycommon.RelayInfo{UsePrice: true}
	total := &dto.RealtimeUsage{TotalTokens: math.MaxInt32 - 1, InputTokens: 3,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: 3}}
	segment := &dto.RealtimeUsage{TotalTokens: 2, InputTokens: 2,
		InputTokenDetails: dto.InputTokenDetails{TextTokens: 2}}
	estimate := &dto.RealtimeUsage{TotalTokens: 4, InputTokens: 4}
	var clamp *common.QuotaClamp
	require.ErrorAs(t, preConsumeUsage(nil, info, segment, total, estimate), &clamp)
	assert.Equal(t, math.MaxInt32, total.TotalTokens)
	assert.Equal(t, 5, total.InputTokens)
	assert.Equal(t, 5, total.InputTokenDetails.TextTokens)
	assert.Zero(t, *segment)
	assert.Zero(t, *estimate)
}
