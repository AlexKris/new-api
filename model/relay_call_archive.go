package model

type RelayCallArchive struct {
	Id                int    `json:"id" gorm:"index:idx_relay_call_archives_created_at_id,priority:2"`
	RequestId         string `json:"request_id" gorm:"type:varchar(64);uniqueIndex;not null"`
	UserId            int    `json:"user_id" gorm:"index"`
	TokenId           int    `json:"token_id" gorm:"index"`
	ChannelId         int    `json:"channel_id" gorm:"index"`
	ModelName         string `json:"model_name" gorm:"index"`
	RelayMode         int    `json:"relay_mode"`
	RelayFormat       string `json:"relay_format" gorm:"type:varchar(32)"`
	IsStream          bool   `json:"is_stream"`
	RequestBodyBytes  int    `json:"request_body_bytes"`
	ResponseBodyBytes int    `json:"response_body_bytes"`
	RequestTruncated  bool   `json:"request_truncated"`
	ResponseTruncated bool   `json:"response_truncated"`
	StatusCode        int    `json:"status_code"`
	ErrorMessage      string `json:"error_message" gorm:"type:text"`
	CreatedAt         int64  `json:"created_at" gorm:"bigint;index:idx_relay_call_archives_created_at_id,priority:1"`
	UpdatedAt         int64  `json:"updated_at" gorm:"bigint"`
}

func SaveRelayCallArchive(archive *RelayCallArchive) error {
	if archive == nil || archive.RequestId == "" {
		return nil
	}
	return DB.Create(archive).Error
}

func GetRelayCallArchiveByRequestId(requestId string) (*RelayCallArchive, error) {
	archive := &RelayCallArchive{}
	err := DB.Where("request_id = ?", requestId).First(archive).Error
	return archive, err
}

func DeleteRelayCallArchivesBefore(createdAt int64) error {
	// Select IDs first: DELETE ... LIMIT is not portable across supported databases.
	const batchSize = 1000
	for {
		var ids []int
		if err := DB.Model(&RelayCallArchive{}).Where("created_at < ?", createdAt).
			Order("created_at, id").Limit(batchSize).Pluck("id", &ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		if err := DB.Where("id IN ? AND created_at < ?", ids, createdAt).Delete(&RelayCallArchive{}).Error; err != nil {
			return err
		}
	}
}
