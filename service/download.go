package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
)

// WorkerRequest Worker请求的数据结构
type WorkerRequest struct {
	URL     string            `json:"url"`
	Key     string            `json:"key"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// DoWorkerRequest 通过Worker发送请求
func DoWorkerRequest(req *WorkerRequest) (*http.Response, error) {
	if !system_setting.EnableWorker() {
		return nil, fmt.Errorf("worker not enabled")
	}
	if !system_setting.WorkerAllowHttpImageRequestEnabled && !strings.HasPrefix(req.URL, "https") {
		return nil, fmt.Errorf("only support https url")
	}

	// SSRF防护：验证请求URL
	fetchSetting := system_setting.GetFetchSetting()
	if err := common.ValidateURLWithFetchSetting(req.URL, fetchSetting.EnableSSRFProtection, fetchSetting.AllowPrivateIp, fetchSetting.DomainFilterMode, fetchSetting.IpFilterMode, fetchSetting.DomainList, fetchSetting.IpList, fetchSetting.AllowedPorts, fetchSetting.ApplyIPFilterForDomain); err != nil {
		return nil, fmt.Errorf("request reject: %v", err)
	}

	workerUrl := system_setting.WorkerUrl
	if !strings.HasSuffix(workerUrl, "/") {
		workerUrl += "/"
	}

	// 序列化worker请求数据
	workerPayload, err := common.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal worker payload: %v", err)
	}

	return GetHttpClient().Post(workerUrl, "application/json", bytes.NewBuffer(workerPayload))
}

func DoDownloadRequest(originUrl string, reason ...string) (resp *http.Response, err error) {
	return DoDownloadRequestWithContext(nil, originUrl, reason...)
}

func DoDownloadRequestWithContext(c *gin.Context, originUrl string, reason ...string) (resp *http.Response, err error) {
	safeLogURL := RedactURLForLog(originUrl)
	decision, hasDecision := GetDataMaskingDecision(c)
	protectedMode := hasDecision && decision != nil && decision.ProtectionRequired
	// In mandatory data masking protected mode, NEVER delegate to an external
	// Worker because the Worker follows redirects remotely without local
	// per-hop CheckRedirect URL masking inspection. Always use the local
	// SSRF-protected direct HTTP client with per-hop CheckRedirect validation.
	if system_setting.EnableWorker() && !protectedMode {
		common.SysLog(common.LogText("downloading file from worker: %s, reason: %s", safeLogURL, strings.Join(reason, ", ")))
		req := &WorkerRequest{
			URL: originUrl,
			Key: system_setting.WorkerValidKey,
		}
		return DoWorkerRequest(req)
	} else {
		// SSRF防护：验证请求URL（非Worker模式或保护态强制本地逐跳校验）
		if err := ValidateSSRFProtectedFetchURL(originUrl); err != nil {
			return nil, fmt.Errorf("request reject: %v", err)
		}

		common.SysLog(common.LogText("downloading from origin: %s, reason: %s", safeLogURL, strings.Join(reason, ", ")))
		client := GetSSRFProtectedHTTPClient()
		if protectedMode {
			cloned := *client
			baseCheck := client.CheckRedirect
			cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				if baseCheck != nil {
					if rErr := baseCheck(req, via); rErr != nil {
						return rErr
					}
				}
				if apiErr := ValidateExternalImageURLBeforeFetch(c, req.URL.String()); apiErr != nil {
					return apiErr
				}
				return nil
			}
			client = &cloned
		}
		return client.Get(originUrl)
	}
}
