package gateway

type UserDailyIdentityFirstStats struct {
	ID         int64                  `gorm:"primaryKey;autoIncrement;column:id"`
	Pubkey     string                 `gorm:"type:varchar(128);not null;column:pubkey"`
	Type       string                 `gorm:"type:varchar(32);not null;column:type"`
	RecordDate string                 `gorm:"type:varchar(20);not null;column:record_date"` // format: YYYY-MM-DD UTC+9
	UserAgent  map[string]interface{} `gorm:"type:jsonb;serializer:json;column:user_agent"`
	Os         string                 `gorm:"type:varchar(32);default:'';column:os"`
	AppName    string                 `gorm:"type:varchar(64);default:'';column:app_name"`
	Version    string                 `gorm:"type:varchar(32);default:'';column:version"`
	Path       string                 `gorm:"type:varchar(255);default:'';column:path"`
	CreatedAt  int64                  `gorm:"type:bigint;not null;column:created_at"`
}

// TableName specifies the corresponding database table name
func (UserDailyIdentityFirstStats) TableName() string {
	return "user_daily_identity_first_stats"
}
