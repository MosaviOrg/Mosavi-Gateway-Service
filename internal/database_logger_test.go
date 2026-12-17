package internal

import (
	"context"
	"testing"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The gorm logger must hide bound values: gorm only does that when the logger it holds implements gorm.ParamsFilter.
func TestRedactLoggerHidesBoundValues(t *testing.T) {
	var l logger.Interface = newRedactLogger(logger.Default, "secret")
	f, ok := l.(gorm.ParamsFilter)
	if !ok {
		t.Fatal("redactLogger does not implement gorm.ParamsFilter; gorm would log bound values")
	}
	sql, params := f.ParamsFilter(context.Background(), "INSERT INTO t (pubkey) VALUES ($1)", "0123456789abcdef")
	if sql != "INSERT INTO t (pubkey) VALUES ($1)" || len(params) != 0 {
		t.Fatalf("ParamsFilter must return the statement without its values, got %q %v", sql, params)
	}
	if _, ok := l.LogMode(logger.Info).(gorm.ParamsFilter); !ok {
		t.Fatal("the logger returned by LogMode lost ParamsFilter")
	}
}
