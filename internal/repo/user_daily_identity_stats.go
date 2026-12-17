package repo

import (
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model/schema/gateway"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"gorm.io/gorm/clause"
)

// statsWriteLog limits the error for a statistics write that failed after every retry: it happens once per verified
// request while the database is down.
var statsWriteLog = log.NewLimiter(30 * time.Second)

// logStatsWriteFailed logs a statistics write that failed after every retry (rate-limited).
func logStatsWriteFailed(ctxLog *log.ContextLogger, table string, attempts int, err error) {
	if ok, n := statsWriteLog.Allow(); ok {
		ctxLog.Errorf("statistics write to %s failed after %d attempts (%d more failed writes since the last line): %s",
			table, attempts, n, log.SafeErr(err))
	}
}

// SaveUserDailyIdentityStats saves a user's daily identity stats
// The database already has a unique index (pubkey + type WHERE type='register'), which prevents duplicate inserts automatically
func SaveUserDailyIdentityStats(apiCtx *apicontext.ApiContext, stats gateway.UserDailyIdentityStats) {
	ctxLog := log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId())

	// Retry [DBMaxRetries] times with an interval of [DBRetryInterval] seconds
	var err error
	for i := 0; i < internal.EnvConfig.Basic.DBMaxRetries; i++ {
		now := time.Now()
		// Use the UTC+9 time zone (Tokyo)
		utc9Location := time.FixedZone("UTC+9", 9*60*60)
		nowUTC9 := now.In(utc9Location)
		stats.RecordDate = nowUTC9.Format(time.DateOnly) + " UTC+9"
		stats.CreatedAt = nowUTC9.UnixMilli()

		err = internal.WriteDB.Create(&stats).Error // insert using the write database

		if err != nil && (
		// PostgreSQL unique constraint error
		strings.Contains(err.Error(), "(SQLSTATE 23505)") ||
			// Generic check
			containsString(err.Error(), "duplicate key") ||
			containsString(err.Error(), "ux_user_daily_identity_stats_register")) {
			return // already exists, return normally
		}

		if err == nil {
			ctxLog.Debugf("daily identity stats recorded - Pubkey: %s, Type: %s", logmask.Pubkey(stats.Pubkey), stats.Type)
			return // inserted successfully, return
		}

		ctxLog.Debugf("daily identity stats insert attempt %d failed: %s", i+1, log.SafeErr(err))

		if i < internal.EnvConfig.Basic.DBMaxRetries-1 {
			time.Sleep(time.Duration(internal.EnvConfig.Basic.DBRetryInterval) * time.Second) // wait a while before retrying
		}
	}
	// If it still fails after all retries, log the last error
	if err != nil {
		logStatsWriteFailed(ctxLog, "user_daily_identity_stats", internal.EnvConfig.Basic.DBMaxRetries, err)
	}
}

// containsString checks whether the string contains the substring (case-insensitive)
func containsString(str, substr string) bool {
	return len(str) >= len(substr) && (str == substr ||
		len(str) > len(substr) && (str[:len(substr)] == substr ||
			str[len(str)-len(substr):] == substr ||
			findSubstring(str, substr)))
}

// findSubstring looks for the substring in the string
func findSubstring(str, substr string) bool {
	for i := 0; i <= len(str)-len(substr); i++ {
		if str[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// UpsertUserDailyIdentityStats inserts or updates a user's daily identity stats
// It uses GORM's ON CONFLICT DO UPDATE for an efficient upsert
// Conflict condition: pubkey + type + record_date
func UpsertUserDailyIdentityStats(apiCtx *apicontext.ApiContext, stats gateway.UserDailyIdentityStats) {
	ctxLog := log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId())

	// Set the date field (format: YYYY-MM-DD UTC+9)
	now := time.Now()
	// Use the UTC+9 time zone (Tokyo)
	utc9Location := time.FixedZone("UTC+9", 9*60*60)
	nowUTC9 := now.In(utc9Location)
	stats.RecordDate = nowUTC9.Format(time.DateOnly) + " UTC+9"
	stats.CreatedAt = nowUTC9.UnixMilli()

	// Retry [DBMaxRetries] times with an interval of [DBRetryInterval] seconds
	var err error
	for i := 0; i < internal.EnvConfig.Basic.DBMaxRetries; i++ {
		// Use GORM's Clauses for ON CONFLICT DO UPDATE
		result := internal.WriteDB.Clauses(clause.OnConflict{
			Columns: []clause.Column{
				{Name: "pubkey"},
				{Name: "type"},
				{Name: "record_date"},
			},
			DoUpdates: clause.AssignmentColumns([]string{"user_agent", "created_at"}),
		}).Create(&stats)

		if result.Error == nil {
			return // success, return
		}

		err = result.Error
		ctxLog.Debugf("daily identity stats upsert attempt %d failed: %s", i+1, log.SafeErr(err))

		// Keep retrying
		if i < internal.EnvConfig.Basic.DBMaxRetries-1 {
			time.Sleep(time.Duration(internal.EnvConfig.Basic.DBRetryInterval) * time.Second)
		}
	}

	// If it still fails after all retries, log the last error
	if err != nil {
		logStatsWriteFailed(ctxLog, "user_daily_identity_stats", internal.EnvConfig.Basic.DBMaxRetries, err)
	}
}

// SaveUserDailyIdentityFirstStats saves a user's daily first-access stats
// It uses GORM's ON CONFLICT DO NOTHING so that the same pubkey + type + record_date is inserted only once
func SaveUserDailyIdentityFirstStats(apiCtx *apicontext.ApiContext, stats gateway.UserDailyIdentityFirstStats) {
	ctxLog := log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId())

	// Retry [DBMaxRetries] times with an interval of [DBRetryInterval] seconds
	var err error
	for i := 0; i < internal.EnvConfig.Basic.DBMaxRetries; i++ {
		now := time.Now()
		// Use the UTC+9 time zone (Tokyo)
		utc9Location := time.FixedZone("UTC+9", 9*60*60)
		nowUTC9 := now.In(utc9Location)
		stats.RecordDate = nowUTC9.Format("2006-01-02") + " UTC+9"
		stats.CreatedAt = nowUTC9.UnixMilli()

		// Use GORM's Clauses for ON CONFLICT DO NOTHING
		result := internal.WriteDB.Clauses(clause.OnConflict{
			Columns: []clause.Column{
				{Name: "pubkey"},
				{Name: "type"},
				{Name: "record_date"},
			},
			DoNothing: true, // do nothing on conflict
		}).Create(&stats)

		err = result.Error

		if err != nil && (
		// PostgreSQL unique constraint error
		strings.Contains(err.Error(), "(SQLSTATE 23505)") ||
			// Generic check
			containsString(err.Error(), "duplicate key") ||
			containsString(err.Error(), "ux_user_daily_identity_first_stats")) {
			return // already exists, return normally
		}

		if err == nil {
			if result.RowsAffected > 0 {
				ctxLog.Debugf("first access of the day recorded - Pubkey: %s, Type: %s, Path: %s",
					logmask.Pubkey(stats.Pubkey), stats.Type, log.MaskPath(stats.Path))
			}
			return // success, return
		}

		ctxLog.Debugf("first access stats insert attempt %d failed: %s", i+1, log.SafeErr(err))

		if i < internal.EnvConfig.Basic.DBMaxRetries-1 {
			time.Sleep(time.Duration(internal.EnvConfig.Basic.DBRetryInterval) * time.Second) // wait a while before retrying
		}
	}
	// If it still fails after all retries, log the last error
	if err != nil {
		logStatsWriteFailed(ctxLog, "user_daily_identity_first_stats", internal.EnvConfig.Basic.DBMaxRetries, err)
	}
}
