package gateway

type ReqLog struct {
	ID         uint   `gorm:"primaryKey;autoIncrement"`
	Pubkey     string `gorm:"type:varchar(255)"`
	BaseUrl    string `gorm:"type:varchar(255)"`
	Method     string `gorm:"type:varchar(50)"`
	Header     string `gorm:"type:text"`
	Path       string `gorm:"type:text"`
	Data       string `gorm:"type:text"`
	ExecResult string `gorm:"type:text"`
	UserAgent  string `gorm:"type:varchar(255)"`
	IP         string `gorm:"type:varchar(255)"`
	Timestamp  int64  `gorm:"type:bigint default 0"`
	CreatedAt  int64  `gorm:"type:bigint"`
}

// TableName specifies the database table name for kinds
func (ReqLog) TableName() string {
	return "gateway.req_log"
}
