package openai

import (
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relay/channel"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"

	"github.com/bytedance/gopkg/util/gopool"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

const realtimePolicyRecheckInterval = 2 * time.Second

func OpenaiRealtimeHandler(c *gin.Context, info *relaycommon.RelayInfo) (*types.NewAPIError, *dto.RealtimeUsage) {
	if info == nil || info.ClientWs == nil || info.TargetWs == nil {
		return types.NewError(fmt.Errorf("invalid websocket connection"), types.ErrorCodeBadResponse), nil
	}

	info.IsStream = true
	clientConn := info.ClientWs
	targetConn := info.TargetWs

	readerClosed := make(chan struct{}, 2)
	errChan := make(chan error, 2)
	dmErrChan := make(chan *types.NewAPIError, 1)
	stop := make(chan struct{})
	var readers sync.WaitGroup
	usage := &realtimeUsageAccumulator{}

	// Each connection keeps one reader and one writer. All accounting and
	// mutable session metadata share the same lock across the two directions.
	readAndForward := func(fromClient bool) {
		defer readers.Done()
		defer func() {
			if r := recover(); r != nil {
				errChan <- fmt.Errorf("panic in realtime reader: %v", r)
			}
			readerClosed <- struct{}{}
		}()
		source, target := targetConn, clientConn
		if fromClient {
			source, target = clientConn, targetConn
		}
		var lastPolicyCheck time.Time
		var lastPolicyVer int64
		for {
			select {
			case <-stop:
				return
			default:
			}
			_, message, err := source.ReadMessage()
			if err != nil {
				if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					errChan <- fmt.Errorf("error reading realtime message: %w", err)
				}
				return
			}
			var event dto.RealtimeEvent
			if err := common.Unmarshal(message, &event); err != nil {
				errChan <- fmt.Errorf("error unmarshalling realtime message: %w", err)
				return
			}

			err = usage.recordEvent(c, info, event, fromClient)
			if err != nil {
				errChan <- err
				return
			}
			if fromClient {
				curVer := model.ChannelMaskingPolicyVersion()
				if lastPolicyCheck.IsZero() || curVer != lastPolicyVer || time.Since(lastPolicyCheck) >= realtimePolicyRecheckInterval {
					if dmErr := channel.VerifyOutboundDataMaskingPolicyOnly(c, info); dmErr != nil {
						select {
						case dmErrChan <- dmErr:
						default:
						}
						return
					}
					lastPolicyCheck = time.Now()
					lastPolicyVer = curVer
				}
			}
			if err := helper.WssString(c, target, string(message)); err != nil {
				errChan <- fmt.Errorf("error forwarding realtime message: %w", err)
				return
			}
		}
	}

	readers.Add(2)
	gopool.Go(func() { readAndForward(true) })
	gopool.Go(func() { readAndForward(false) })
	select {
	case <-readerClosed:
	case <-c.Request.Context().Done():
	}

	// Closing both sockets unblocks a peer reader or writer. Join both readers
	// before final aggregation, so no usage or RelayInfo field can change after
	// the caller starts settlement (or reuses the Gin context).
	close(stop)
	_ = clientConn.Close()
	_ = targetConn.Close()
	readers.Wait()
	close(errChan)
	for err := range errChan {
		logger.LogError(c, "realtime error: "+err.Error())
	}
	if usage.local.TotalTokens != 0 {
		if err := preConsumeUsage(c, info, &usage.local, &usage.total, nil); err != nil {
			logger.LogError(c, "error reserving final realtime usage: "+err.Error())
		}
	}
	var dmErr *types.NewAPIError
	select {
	case dmErr = <-dmErrChan:
	default:
	}
	return dmErr, &usage.total
}

type realtimeUsageAccumulator struct {
	mu    sync.Mutex
	local dto.RealtimeUsage
	total dto.RealtimeUsage
}

// Tools, audio formats, first-response metadata and usage must move together:
// token counting in either direction reads that session metadata.
// Reservation also updates RelayInfo, so it stays serialized with segment
// transfer and token counting. Slow quota I/O therefore delays both directions.
// This handler adds no storage deadline: request cancellation closes the sockets
// but does not cancel an in-flight quota operation. The reader join must wait
// for that operation to return before final settlement can safely begin.
func (usage *realtimeUsageAccumulator) recordEvent(c *gin.Context, info *relaycommon.RelayInfo, event dto.RealtimeEvent, fromClient bool) error {
	usage.mu.Lock()
	defer usage.mu.Unlock()
	if fromClient {
		if event.Type == dto.RealtimeEventTypeSessionUpdate && event.Session != nil && event.Session.Tools != nil {
			info.RealtimeTools = event.Session.Tools
		}
	} else {
		info.SetFirstResponseTime()
		if event.Type == dto.RealtimeEventTypeSessionUpdated || event.Type == dto.RealtimeEventTypeSessionCreated {
			if event.Session != nil {
				info.InputAudioFormat = common.GetStringIfEmpty(event.Session.InputAudioFormat, info.InputAudioFormat)
				info.OutputAudioFormat = common.GetStringIfEmpty(event.Session.OutputAudioFormat, info.OutputAudioFormat)
			}
			return nil
		}
		if event.Type == dto.RealtimeEventTypeResponseDone {
			if event.Response == nil {
				return fmt.Errorf("realtime response.done payload is missing")
			}
			if event.Response.Usage != nil {
				segment := *event.Response.Usage
				return preConsumeUsage(c, info, &segment, &usage.total, &usage.local)
			}
		}
	}

	textTokens, audioTokens, err := service.CountTokenRealtime(info, event, info.UpstreamModelName)
	if err != nil {
		return fmt.Errorf("error counting realtime tokens: %w", err)
	}
	logger.LogInfo(c, fmt.Sprintf("type: %s, textToken: %d, audioToken: %d", event.Type, textTokens, audioTokens))
	totalTokens, clamp := common.QuotaFromFloatChecked(float64(textTokens) + float64(audioTokens))
	delta := dto.RealtimeUsage{TotalTokens: totalTokens}
	if fromClient || event.Type == dto.RealtimeEventTypeResponseDone {
		delta.InputTokens = totalTokens
		delta.InputTokenDetails.TextTokens = textTokens
		delta.InputTokenDetails.AudioTokens = audioTokens
	} else {
		delta.OutputTokens = totalTokens
		delta.OutputTokenDetails.TextTokens = textTokens
		delta.OutputTokenDetails.AudioTokens = audioTokens
	}
	usageClamp, err := addRealtimeUsage(&usage.local, delta)
	if err != nil {
		return err
	}
	if clamp == nil {
		clamp = usageClamp
	}
	if clamp != nil {
		if info.QuotaClamp == nil {
			info.QuotaClamp = clamp
		}
		return clamp
	}
	if !fromClient && event.Type == dto.RealtimeEventTypeResponseDone {
		info.IsFirstRequest = false
		return preConsumeUsage(c, info, &usage.local, &usage.total, nil)
	}
	return nil
}

func preConsumeUsage(ctx *gin.Context, info *relaycommon.RelayInfo, usage *dto.RealtimeUsage, totalUsage *dto.RealtimeUsage, replacedEstimate *dto.RealtimeUsage) error {
	if info == nil || usage == nil || totalUsage == nil || usage == totalUsage || replacedEstimate == totalUsage {
		return fmt.Errorf("invalid usage pointer")
	}
	segment := *usage
	if segment == (dto.RealtimeUsage{}) {
		if replacedEstimate != nil {
			*replacedEstimate = dto.RealtimeUsage{}
		}
		return nil
	}
	clamp, err := addRealtimeUsage(totalUsage, segment)
	if err != nil {
		return err
	}
	// Upstream usage has occurred even when the reservation fails. Transfer it
	// once before attempting billing so shutdown cannot aggregate it a second time.
	*usage = dto.RealtimeUsage{}
	if replacedEstimate != nil {
		*replacedEstimate = dto.RealtimeUsage{}
	}
	if clamp != nil {
		if info.QuotaClamp == nil {
			info.QuotaClamp = clamp
		}
		return clamp
	}
	return service.PreWssConsumeQuota(ctx, info, &segment)
}

func addRealtimeUsage(total *dto.RealtimeUsage, segment dto.RealtimeUsage) (*common.QuotaClamp, error) {
	counters := []struct {
		name  string
		total *int
		delta int
	}{
		{"total_tokens", &total.TotalTokens, segment.TotalTokens},
		{"input_tokens", &total.InputTokens, segment.InputTokens},
		{"output_tokens", &total.OutputTokens, segment.OutputTokens},
		{"input.cached_tokens", &total.InputTokenDetails.CachedTokens, segment.InputTokenDetails.CachedTokens},
		{"input.cached_creation_tokens", &total.InputTokenDetails.CachedCreationTokens, segment.InputTokenDetails.CachedCreationTokens},
		{"input.cache_write_tokens", &total.InputTokenDetails.CacheWriteTokens, segment.InputTokenDetails.CacheWriteTokens},
		{"input.text_tokens", &total.InputTokenDetails.TextTokens, segment.InputTokenDetails.TextTokens},
		{"input.audio_tokens", &total.InputTokenDetails.AudioTokens, segment.InputTokenDetails.AudioTokens},
		{"input.image_tokens", &total.InputTokenDetails.ImageTokens, segment.InputTokenDetails.ImageTokens},
		{"output.text_tokens", &total.OutputTokenDetails.TextTokens, segment.OutputTokenDetails.TextTokens},
		{"output.audio_tokens", &total.OutputTokenDetails.AudioTokens, segment.OutputTokenDetails.AudioTokens},
		{"output.image_tokens", &total.OutputTokenDetails.ImageTokens, segment.OutputTokenDetails.ImageTokens},
		{"output.reasoning_tokens", &total.OutputTokenDetails.ReasoningTokens, segment.OutputTokenDetails.ReasoningTokens},
	}
	for _, counter := range counters {
		if counter.delta < 0 || *counter.total < 0 {
			return nil, fmt.Errorf("realtime %s cannot be negative", counter.name)
		}
	}
	var firstClamp *common.QuotaClamp
	for _, counter := range counters {
		if counter.delta > math.MaxInt32 || *counter.total > math.MaxInt32-counter.delta {
			value, clamp := common.QuotaFromFloatChecked(float64(*counter.total) + float64(counter.delta))
			*counter.total = value
			if firstClamp == nil {
				firstClamp = clamp
			}
		} else {
			*counter.total += counter.delta
		}
	}
	return firstClamp, nil
}
