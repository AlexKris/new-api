package helper

import (
	"errors"
	"fmt"

	rootcommon "github.com/QuantumNous/new-api/common"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	hostreasoning "github.com/QuantumNous/new-api/setting/reasoning"
	"github.com/gin-gonic/gin"
)

// ResolveMappedModelName resolves chained channel model_mapping redirects
// (including reasoning base-model fallback) and detects redirect cycles.
func ResolveMappedModelName(modelMapping string, originModel string) (string, bool, error) {
	if modelMapping == "" || modelMapping == "{}" || originModel == "" {
		return originModel, false, nil
	}
	modelMap := make(map[string]string)
	if err := rootcommon.Unmarshal([]byte(modelMapping), &modelMap); err != nil {
		return "", false, fmt.Errorf("unmarshal_model_mapping_failed")
	}

	currentModel := originModel
	visitedModels := map[string]bool{
		currentModel: true,
	}
	isMapped := false
	for {
		mappedModel, exists := modelMap[currentModel]
		baseModel := hostreasoning.BaseModelName(currentModel)
		if (!exists || mappedModel == "") && baseModel != currentModel {
			mappedModel, exists = modelMap[baseModel]
		}
		if !exists || mappedModel == "" {
			break
		}
		if visitedModels[mappedModel] {
			if mappedModel == currentModel {
				if currentModel == originModel {
					return originModel, false, nil
				}
				isMapped = true
				break
			}
			return "", false, errors.New("model_mapping_contains_cycle")
		}
		visitedModels[mappedModel] = true
		currentModel = mappedModel
		isMapped = true
	}
	if !isMapped {
		return originModel, false, nil
	}
	return currentModel, true, nil
}

func ModelMappedHelper(c *gin.Context, info *relaycommon.RelayInfo, request dto.Request) error {
	if info.ChannelMeta == nil {
		info.ChannelMeta = &relaycommon.ChannelMeta{}
	}

	mappedModel, isMapped, err := ResolveMappedModelName(c.GetString("model_mapping"), info.OriginModelName)
	if err != nil {
		return err
	}
	info.IsModelMapped = isMapped
	if isMapped {
		info.UpstreamModelName = mappedModel
	}

	if request != nil {
		request.SetModelName(info.UpstreamModelName)
	}
	return nil
}
