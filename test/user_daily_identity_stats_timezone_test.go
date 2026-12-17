package main

import (
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model/schema/gateway"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
)

// TestSaveUserDailyIdentityStatsTimezone tests the time zone consistency of SaveUserDailyIdentityStats
// It verifies that record_date and created_at are both based on the UTC+9 time zone
func TestSaveUserDailyIdentityStatsTimezone(t *testing.T) {
	// Initialize the config and the database
	internal.EnvConfig = internal.NewEnv()
	internal.InitDB()

	if internal.WriteDB == nil {
		t.Fatal("Database connection failed")
	}

	// Create the ApiContext for the test
	apiCtx := apicontext.New()
	apiCtx.TraceId = "test-timezone-" + time.Now().Format("20060102150405")

	t.Run("verify the time zone consistency of record_date and created_at", func(t *testing.T) {
		// Prepare the test data
		testPubkey := "test_timezone_pubkey_" + time.Now().Format("20060102150405")
		stats := gateway.UserDailyIdentityStats{
			Pubkey: testPubkey,
			Type:   "launch",
			UserAgent: map[string]interface{}{
				"OS":      "ios",
				"Version": "1.3.1",
				"Device":  "iPhone15,2",
			},
		}

		// Record the time before the insert (for verification)
		beforeInsert := time.Now()
		utc9Location := time.FixedZone("UTC+9", 9*60*60)
		beforeInsertUTC9 := beforeInsert.In(utc9Location)
		expectedRecordDate := beforeInsertUTC9.Format("2006-01-02") + " UTC+9"

		t.Logf("time before insert (local): %s", beforeInsert.Format("2006-01-02 15:04:05"))
		t.Logf("time before insert (UTC+9): %s", beforeInsertUTC9.Format("2006-01-02 15:04:05"))
		t.Logf("expected RecordDate: %s", expectedRecordDate)

		// Call the save function
		repo.SaveUserDailyIdentityStats(apiCtx, stats)

		// Query the row just inserted from the database
		var result gateway.UserDailyIdentityStats
		err := internal.WriteDB.Where("pubkey = ? AND type = ?", testPubkey, "launch").
			First(&result).Error

		if err != nil {
			t.Fatalf("query failed: %v", err)
		}

		t.Logf("database query result:")
		t.Logf("  ID: %d", result.ID)
		t.Logf("  Pubkey: %s", result.Pubkey)
		t.Logf("  Type: %s", result.Type)
		t.Logf("  RecordDate: %s", result.RecordDate)
		t.Logf("  CreatedAt: %d", result.CreatedAt)

		// Verify the RecordDate format
		if result.RecordDate != expectedRecordDate {
			t.Errorf("unexpected RecordDate: got %s, want %s", result.RecordDate, expectedRecordDate)
		}

		// Convert the created_at timestamp to UTC+9 time
		createdAtTime := time.UnixMilli(result.CreatedAt)
		createdAtUTC := createdAtTime.UTC()
		createdAtUTC9 := createdAtTime.In(utc9Location)

		t.Logf("CreatedAt timestamp conversion:")
		t.Logf("  UTC time: %s", createdAtUTC.Format("2006-01-02 15:04:05"))
		t.Logf("  UTC+9 time: %s", createdAtUTC9.Format("2006-01-02 15:04:05"))

		// Extract the date part from RecordDate (strip the " UTC+9" suffix)
		recordDateStr := result.RecordDate
		if len(recordDateStr) >= 16 && recordDateStr[len(recordDateStr)-6:] == " UTC+9" {
			recordDateStr = recordDateStr[:len(recordDateStr)-6]
		}

		// Extract the date part from created_at (UTC+9 time zone)
		createdAtDateStr := createdAtUTC9.Format("2006-01-02")

		t.Logf("date comparison:")
		t.Logf("  RecordDate date: %s", recordDateStr)
		t.Logf("  CreatedAt UTC+9 date: %s", createdAtDateStr)

		// Verify: the date parts of RecordDate and CreatedAt must match (both based on UTC+9)
		if recordDateStr != createdAtDateStr {
			t.Errorf("❌ time zone mismatch! RecordDate=%s, CreatedAt(UTC+9)=%s", recordDateStr, createdAtDateStr)
			t.Errorf("this means RecordDate and CreatedAt use different time zones")
		} else {
			t.Logf("✅ time zone consistency check passed! RecordDate and CreatedAt are both based on the UTC+9 time zone")
		}

		// Clean up the test data
		t.Cleanup(func() {
			internal.WriteDB.Delete(&result)
			t.Log("test data cleaned up")
		})
	})

	t.Run("boundary test - UTC+9 day rollover", func(t *testing.T) {
		// Specify a test timestamp (milliseconds)
		// Example: 1766534367247 corresponds to UTC: 2025-12-23 23:59:27, UTC+9: 2025-12-24 08:59:27
		testTimestamp := int64(1766534399000) // change this value to test other timestamps

		utc9Location := time.FixedZone("UTC+9", 9*60*60)

		// Convert the timestamp to a time object
		testTime := time.UnixMilli(testTimestamp)
		testTimeUTC := testTime.UTC()
		testTimeUTC9 := testTime.In(utc9Location)

		t.Logf("=== test timestamp: %d ===", testTimestamp)
		t.Logf("UTC time: %s", testTimeUTC.Format("2006-01-02 15:04:05"))
		t.Logf("UTC+9 time: %s", testTimeUTC9.Format("2006-01-02 15:04:05"))
		t.Logf("expected RecordDate: %s UTC+9", testTimeUTC9.Format("2006-01-02"))
		t.Logf("")

		// Create a simulated stats object with the time set manually
		testPubkey := "test_boundary_pubkey_" + time.Now().Format("20060102150405")
		stats := gateway.UserDailyIdentityStats{
			Pubkey:     testPubkey,
			Type:       "launch",
			RecordDate: testTimeUTC9.Format("2006-01-02") + " UTC+9", // set RecordDate manually
			CreatedAt:  testTimestamp,                                // set CreatedAt manually
			UserAgent: map[string]interface{}{
				"OS":      "android",
				"Version": "2.0.0",
				"Device":  "Pixel5",
			},
		}

		// Insert into the database directly (bypassing the repo function, which sets the time automatically)
		err := internal.WriteDB.Create(&stats).Error
		if err != nil {
			t.Fatalf("failed to insert data: %v", err)
		}

		t.Logf("data inserted, ID: %d", stats.ID)

		// Query the row just inserted from the database
		var result gateway.UserDailyIdentityStats
		err = internal.WriteDB.Where("pubkey = ? AND type = ?", testPubkey, "launch").
			First(&result).Error

		if err != nil {
			t.Fatalf("query failed: %v", err)
		}

		t.Logf("\n=== database query result ===")
		t.Logf("ID: %d", result.ID)
		t.Logf("Pubkey: %s", result.Pubkey)
		t.Logf("RecordDate: %s", result.RecordDate)
		t.Logf("CreatedAt: %d", result.CreatedAt)

		// Verify time zone consistency
		createdAtTime := time.UnixMilli(result.CreatedAt)
		createdAtUTC := createdAtTime.UTC()
		createdAtUTC9 := createdAtTime.In(utc9Location)

		t.Logf("\n=== CreatedAt timestamp conversion ===")
		t.Logf("CreatedAt UTC: %s", createdAtUTC.Format("2006-01-02 15:04:05"))
		t.Logf("CreatedAt UTC+9: %s", createdAtUTC9.Format("2006-01-02 15:04:05"))

		// Extract the dates for comparison
		recordDateStr := result.RecordDate
		if len(recordDateStr) >= 16 && recordDateStr[len(recordDateStr)-6:] == " UTC+9" {
			recordDateStr = recordDateStr[:len(recordDateStr)-6]
		}
		createdAtDateStr := createdAtUTC9.Format("2006-01-02")

		t.Logf("\n=== date consistency check ===")
		t.Logf("RecordDate date: %s", recordDateStr)
		t.Logf("CreatedAt UTC+9 date: %s", createdAtDateStr)

		if recordDateStr != createdAtDateStr {
			t.Errorf("❌ time zone mismatch! RecordDate=%s, CreatedAt(UTC+9)=%s",
				recordDateStr, createdAtDateStr)
			t.Logf("\nanalysis:")
			t.Logf("  the date stored in RecordDate is: %s", recordDateStr)
			t.Logf("  the UTC+9 date of CreatedAt is: %s", createdAtDateStr)
			t.Logf("  this means RecordDate and CreatedAt use different time zones or times")
		} else {
			t.Logf("✅ time zone consistency check passed! RecordDate and CreatedAt are both based on the UTC+9 time zone")
		}

		//// Clean up the test data
		//t.Cleanup(func() {
		//	internal.WriteDB.Delete(&result)
		//	t.Log("\ntest data cleaned up")
		//})
	})

	t.Run("batch insert test - verify the consistency of multiple rows", func(t *testing.T) {
		const testCount = 5
		testPubkeys := make([]string, testCount)

		// Batch insert
		for i := 0; i < testCount; i++ {
			testPubkey := "test_batch_pubkey_" + time.Now().Format("20060102150405") + "_" + string(rune('A'+i))
			testPubkeys[i] = testPubkey

			stats := gateway.UserDailyIdentityStats{
				Pubkey: testPubkey,
				Type:   "launch",
				UserAgent: map[string]interface{}{
					"OS":      "ios",
					"Version": "1.0.0",
					"Index":   i,
				},
			}

			repo.SaveUserDailyIdentityStats(apiCtx, stats)

			// Wait a little to avoid inserting too fast
			time.Sleep(100 * time.Millisecond)
		}

		// Query all rows just inserted
		var results []gateway.UserDailyIdentityStats
		err := internal.WriteDB.Where("pubkey IN ?", testPubkeys).
			Order("id ASC").
			Find(&results).Error

		if err != nil {
			t.Fatalf("batch query failed: %v", err)
		}

		if len(results) != testCount {
			t.Errorf("unexpected number of query results: got %d, want %d", len(results), testCount)
		}

		utc9Location := time.FixedZone("UTC+9", 9*60*60)
		allConsistent := true

		t.Logf("batch insert test result (%d rows):", len(results))
		for i, result := range results {
			// Extract the date
			recordDateStr := result.RecordDate
			if len(recordDateStr) >= 16 && recordDateStr[len(recordDateStr)-6:] == " UTC+9" {
				recordDateStr = recordDateStr[:len(recordDateStr)-6]
			}

			createdAtTime := time.UnixMilli(result.CreatedAt)
			createdAtUTC9 := createdAtTime.In(utc9Location)
			createdAtDateStr := createdAtUTC9.Format("2006-01-02")

			consistent := recordDateStr == createdAtDateStr
			if !consistent {
				allConsistent = false
			}

			status := "✅"
			if !consistent {
				status = "❌"
			}

			t.Logf("  [%d] %s Pubkey=%s, RecordDate=%s, CreatedAt(UTC+9)=%s, consistent=%v",
				i+1, status, result.Pubkey, recordDateStr, createdAtDateStr, consistent)
		}

		if !allConsistent {
			t.Errorf("❌ some batch-inserted rows have a time zone mismatch")
		} else {
			t.Logf("✅ all batch-inserted rows have consistent time zones")
		}

		//// Clean up the test data
		//t.Cleanup(func() {
		//	internal.WriteDB.Where("pubkey IN ?", testPubkeys).Delete(&gateway.UserDailyIdentityStats{})
		//	t.Log("batch test data cleaned up")
		//})
	})
}

// TestAnalyzeExistingData analyzes the data in the existing database and finds records with a time zone mismatch
func TestAnalyzeExistingData(t *testing.T) {
	// Initialize the config and the database
	internal.EnvConfig = internal.NewEnv()
	internal.InitDB()

	if internal.WriteDB == nil {
		t.Fatal("Database connection failed")
	}

	t.Run("analyze the data of 2025-12-23", func(t *testing.T) {
		var results []gateway.UserDailyIdentityStats
		err := internal.WriteDB.Where("record_date = ?", "2025-12-23").
			Order("created_at ASC").
			Limit(100). // limit the number of rows to avoid too much data
			Find(&results).Error

		if err != nil {
			t.Fatalf("query failed: %v", err)
		}

		t.Logf("found %d records with record_date='2025-12-23'", len(results))

		if len(results) == 0 {
			t.Log("no data found, skipping the analysis")
			return
		}

		utc9Location := time.FixedZone("UTC+9", 9*60*60)
		inconsistentCount := 0

		t.Log("\nanalyzing the time zone consistency of the data...")
		t.Log("----------------------------------------")

		for i, result := range results {
			// Extract the date part of RecordDate
			recordDateStr := result.RecordDate
			if len(recordDateStr) >= 16 && recordDateStr[len(recordDateStr)-6:] == " UTC+9" {
				recordDateStr = recordDateStr[:len(recordDateStr)-6]
			}

			// Convert created_at to UTC and UTC+9
			createdAtTime := time.UnixMilli(result.CreatedAt)
			createdAtUTC := createdAtTime.UTC()
			createdAtUTC9 := createdAtTime.In(utc9Location)

			// Date in UTC+9
			createdAtDateUTC9 := createdAtUTC9.Format("2006-01-02")

			// Check whether they match
			consistent := recordDateStr == createdAtDateUTC9

			if !consistent {
				inconsistentCount++
				t.Logf("[%d] ❌ mismatch - ID=%d, Pubkey=%s", i+1, result.ID, result.Pubkey)
				t.Logf("      RecordDate: %s", result.RecordDate)
				t.Logf("      CreatedAt: %d", result.CreatedAt)
				t.Logf("      CreatedAt UTC: %s", createdAtUTC.Format("2006-01-02 15:04:05"))
				t.Logf("      CreatedAt UTC+9: %s", createdAtUTC9.Format("2006-01-02 15:04:05"))
				t.Logf("      RecordDate date: %s, CreatedAt UTC+9 date: %s", recordDateStr, createdAtDateUTC9)
			} else if i < 5 {
				// Print only the first 5 consistent records
				t.Logf("[%d] ✅ consistent - ID=%d, RecordDate=%s, CreatedAt(UTC+9)=%s",
					i+1, result.ID, recordDateStr, createdAtUTC9.Format("2006-01-02 15:04:05"))
			}
		}

		t.Log("----------------------------------------")
		t.Logf("analysis finished:")
		t.Logf("  total records: %d", len(results))
		t.Logf("  time zone consistent: %d", len(results)-inconsistentCount)
		t.Logf("  time zone mismatch: %d", inconsistentCount)

		if inconsistentCount > 0 {
			t.Logf("⚠️  found %d records with a time zone mismatch, possibly because an Upsert updated the created_at field", inconsistentCount)
		} else {
			t.Log("✅ all records have consistent time zones")
		}
	})
}
