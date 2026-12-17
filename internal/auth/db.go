package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"gorm.io/gorm"
)

const defaultAuthMaxOpenConns = 20

var errNoConnection = errors.New("auth db not connected")

// dbStore is the read-only connection to the auth tables (primary database). It reads only the columns of the auth service's tables that the queries below select.
type dbStore struct {
	cfg internal.AuthDB
	mu  sync.RWMutex
	db  *gorm.DB
}

func newDBStore(cfg internal.AuthDB) *dbStore {
	return &dbStore{cfg: cfg}
}

// connectLogEvery: while the auth database cannot be reached, the failure is logged on the first attempt and then on
// every connectLogEvery-th attempt (with reconnectInterval 10 s: every 5 minutes).
const connectLogEvery = 30

// openAuthDB is replaced in tests.
var openAuthDB = internal.OpenAuthDB

// connectLoop retries every reconnectInterval until the connection succeeds; on success it runs onConnected and exits.
func (s *dbStore) connectLoop(onConnected func()) {
	for attempt := 1; ; attempt++ {
		db, err := openAuthDB(s.cfg.DB)
		if err == nil {
			if attempt > 1 {
				log.Infof("[AUTH][DB] connected after %d attempts", attempt)
			}
			if sqlDB, err := db.DB(); err == nil {
				maxOpen := s.cfg.MaxOpenConns
				if maxOpen <= 0 {
					maxOpen = defaultAuthMaxOpenConns
				}
				sqlDB.SetMaxOpenConns(maxOpen)
				sqlDB.SetMaxIdleConns(maxOpen / 2)
				sqlDB.SetConnMaxLifetime(30 * time.Minute)
			} else {
				log.Errorf("[AUTH][DB] get sql.DB failed: %s", log.SafeErr(err))
			}
			s.mu.Lock()
			s.db = db
			s.mu.Unlock()
			onConnected()
			return
		}
		if connectFailureLogged(attempt) {
			log.Errorf("[AUTH][DB] connection failed (attempt %d, retrying every %s; JWT requests get 7502 until it succeeds): %s",
				attempt, reconnectInterval, log.SafeErr(err))
		}
		time.Sleep(reconnectInterval)
	}
}

// connectFailureLogged reports whether the failure of the given connection attempt (1-based) is logged.
func connectFailureLogged(attempt int) bool {
	return attempt == 1 || attempt%connectLogEvery == 0
}

func (s *dbStore) conn() (*gorm.DB, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, errNoConnection
	}
	return s.db, nil
}

// sessionRow holds the auth_session columns read by the gateway.
type sessionRow struct {
	Pubkey           string
	DeviceID         string
	Platform         string
	Status           string
	PendingExpiresAt *time.Time
	IdleExpiresAt    *time.Time
}

// eventRow is the most recent terminated event in auth_session_event.
type eventRow struct {
	Reason           *string
	CreatedAt        time.Time
	SourceDeviceName *string
}

type keyRow struct {
	Kid       string
	PublicJwk string
	Status    string
}

type ruleRow struct {
	Method       string
	PathPattern  string
	Platforms    string
	AllowPending bool
	RequireJWT   bool `gorm:"column:require_jwt"`
}

// loadSession looks up the session by tokenId; when it does not exist, the most recent terminated event is also queried (event is nil when there is none).
func (s *dbStore) loadSession(ctx context.Context, tokenID string) (sessionResult, error) {
	db, err := s.conn()
	if err != nil {
		return sessionResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var rows []sessionRow
	if err := db.WithContext(ctx).Raw(
		`SELECT pubkey, device_id, platform, status, pending_expires_at, idle_expires_at
		   FROM auth_session WHERE token_id = ?`, tokenID).Scan(&rows).Error; err != nil {
		return sessionResult{}, err
	}
	if len(rows) > 0 {
		return sessionResult{session: &rows[0]}, nil
	}

	var events []eventRow
	if err := db.WithContext(ctx).Raw(
		`SELECT reason, created_at, source_device_name
		   FROM auth_session_event
		  WHERE token_id = ? AND event_type = 'terminated'
		  ORDER BY created_at DESC LIMIT 1`, tokenID).Scan(&events).Error; err != nil {
		return sessionResult{}, err
	}
	if len(events) > 0 {
		return sessionResult{event: &events[0]}, nil
	}
	return sessionResult{}, nil
}

func (s *dbStore) loadKeys(ctx context.Context) ([]keyRow, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var rows []keyRow
	err = db.WithContext(ctx).Raw(`SELECT kid, public_jwk::text AS public_jwk, status FROM auth_signing_key`).Scan(&rows).Error
	return rows, err
}

func (s *dbStore) loadRules(ctx context.Context) ([]ruleRow, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var rows []ruleRow
	err = db.WithContext(ctx).Raw(
		`SELECT method, path_pattern, platforms::text AS platforms, allow_pending, require_jwt
		   FROM auth_api_permission WHERE enabled`).Scan(&rows).Error
	return rows, err
}
