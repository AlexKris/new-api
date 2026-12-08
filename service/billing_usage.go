package service

import (
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/dto"
)

const (
	usageBillingPathLocal              = "local"
	usageBillingPathUpstream           = "upstream"
	usageBillingPathOpenAI             = "billing-usage-openai"
	usageBillingPathOpenAIEstimated    = "billing-usage-openai-estimated"
	usageBillingPathAnthropic          = "billing-usage-anthropic"
	usageBillingPathAnthropicEstimated = "billing-usage-anthropic-estimated"
	usageBillingPathGemini             = "billing-usage-gemini"
	usageBillingPathGeminiEstimated    = "billing-usage-gemini-estimated"
)

func effectiveBillingUsage(usage *dto.Usage) *dto.Usage {
	if billingUsage, ok := usageFromBillingUsage(usage); ok {
		return billingUsage
	}
	return usage
}

func usageBillingPathForLog(isLocalCountTokens bool, usage *dto.Usage) string {
	effectiveUsage, ok := usageFromBillingUsage(usage)
	if !ok {
		if isLocalCountTokens {
			return usageBillingPathLocal
		}
		return usageBillingPathUpstream
	}

	switch effectiveUsage.UsageSemantic {
	case dto.BillingUsageSemanticOpenAI:
		if usage.BillingUsage.Estimated {
			return usageBillingPathOpenAIEstimated
		}
		return usageBillingPathOpenAI
	case dto.BillingUsageSemanticAnthropic:
		if usage.BillingUsage.Estimated {
			return usageBillingPathAnthropicEstimated
		}
		return usageBillingPathAnthropic
	case dto.BillingUsageSemanticGemini:
		if usage.BillingUsage.Estimated {
			return usageBillingPathGeminiEstimated
		}
		return usageBillingPathGemini
	}

	return usageBillingPathUpstream
}

func appendUsageBillingPathForLog(other *model.LogOther, isLocalCountTokens bool, usage *dto.Usage) {
	if other == nil {
		return
	}
	other.SetAdmin("usage_billing_path", usageBillingPathForLog(isLocalCountTokens, usage))
}

func appendUsageAuditForLog(
	other *model.LogOther,
	upstreamUsage *dto.Usage,
	isLocalCountTokens bool,
	localPromptTokens int,
	localCompletionTokens int,
	localCoverage string,
) {
	if other == nil {
		return
	}

	usageAudit := make(map[string]interface{})
	if upstreamUsage != nil && !isLocalCountTokens {
		usageAudit["upstream_prompt_tokens"] = upstreamUsage.PromptTokens
		usageAudit["upstream_completion_tokens"] = upstreamUsage.CompletionTokens
		if reasoningTokens := upstreamUsage.GetReasoningTokens(); reasoningTokens > 0 {
			usageAudit["upstream_reasoning_tokens"] = reasoningTokens
		}
	}
	if localPromptTokens > 0 {
		usageAudit["local_prompt_tokens"] = localPromptTokens
	}
	if localCompletionTokens > 0 {
		usageAudit["local_completion_tokens"] = localCompletionTokens
	}
	if localCoverage != "" {
		usageAudit["local_coverage"] = localCoverage
	}
	if len(usageAudit) > 0 {
		other.SetPublic("usage_audit", usageAudit)
	}
}

func usageFromBillingUsage(usage *dto.Usage) (*dto.Usage, bool) {
	if usage == nil || usage.BillingUsage == nil {
		return nil, false
	}
	return usage.BillingUsage.CanonicalUsage()
}
