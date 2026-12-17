package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model/schema/gateway"
)

// TestQueryUserDailyIdentityStats tests queries on the user_daily_identity_stats table
func TestQueryUserDailyIdentityStats(t *testing.T) {
	// Initialize the config and the database
	internal.EnvConfig = internal.NewEnv()
	internal.InitDB()

	if internal.WriteDB == nil {
		t.Fatal("Database connection failed")
	}

	// Query conditions
	testRecordDate := "2025-12-23"
	start := int64(1766499600000)
	end := int64(1766502000000)

	// Build pubkeyList (empty strings excluded)
	pubkeyList := []string{
		"0000000000000000000000000000000000000000000000000000000000000001",
		"0000000000000000000000000000000000000000000000000000000000000002",
	}

	// Query test: query all rows with record_date = 2025-12-23
	t.Run("query all rows with record_date=2025-12-23 and diff them", func(t *testing.T) {
		var results []gateway.UserDailyIdentityStats

		// Choice of approach:
		// 1. If pubkeyList is empty or very small, query all rows directly
		// 2. If pubkeyList is large, query in batches

		useBatchQuery := len(pubkeyList) > 0 && len(pubkeyList) < 100000 // query in batches if there is a pubkeyList of fewer than 100000 entries

		if useBatchQuery {
			// Query in batches (1000 pubkeys per batch)
			batchSize := 1000
			t.Logf("using batch query mode, pubkeyList total: %d, batch size: %d", len(pubkeyList), batchSize)

			for i := 0; i < len(pubkeyList); i += batchSize {
				end := i + batchSize
				if end > len(pubkeyList) {
					end = len(pubkeyList)
				}
				batch := pubkeyList[i:end]

				t.Logf("query batch %d/%d, number of pubkeys: %d", i/batchSize+1, (len(pubkeyList)+batchSize-1)/batchSize, len(batch))

				var batchResults []gateway.UserDailyIdentityStats
				err := internal.WriteDB.
					Where("record_date = ?", testRecordDate).
					Where("created_at >= ?", start).
					Where("created_at < ?", end).
					Where("pubkey IN (?)", batch).
					Order("id").
					Find(&batchResults).Error

				if err != nil {
					t.Errorf("batch query failed: %v", err)
					return
				}

				results = append(results, batchResults...)
			}

			t.Logf("batch query finished, found %d records", len(results))
		} else {
			// Query all rows that match the time condition directly (recommended, best performance)
			t.Logf("using full query mode (diff in memory)")

			err := internal.WriteDB.
				Where("record_date = ?", testRecordDate).
				Where("created_at >= ?", start).
				Where("created_at < ?", end).
				Order("id").
				Find(&results).Error

			if err != nil {
				t.Errorf("query failed: %v", err)
				return
			}

			t.Logf("query succeeded, found %d records", len(results))
		}

		// Extract all pubkeys from the database result
		dbPubkeyMap := make(map[string]bool)
		for _, result := range results {
			dbPubkeyMap[result.Pubkey] = true
		}

		// Convert pubkeyList to a map for lookup
		listPubkeyMap := make(map[string]bool)
		for _, pubkey := range pubkeyList {
			if pubkey != "" {
				listPubkeyMap[pubkey] = true
			}
		}

		// Find the pubkeys that are in pubkeyList but not in the database
		var inListNotInDB []string
		for pubkey := range listPubkeyMap {
			if !dbPubkeyMap[pubkey] {
				inListNotInDB = append(inListNotInDB, pubkey)
			}
		}

		// Find the pubkeys that are in the database but not in pubkeyList
		var inDBNotInList []string
		for pubkey := range dbPubkeyMap {
			if !listPubkeyMap[pubkey] {
				inDBNotInList = append(inDBNotInList, pubkey)
			}
		}

		t.Logf("number of pubkeys in pubkeyList but not in the database: %d", len(inListNotInDB))
		t.Logf("number of pubkeys in the database but not in pubkeyList: %d", len(inDBNotInList))

		// Output to JSON files
		// 1. Pubkeys in pubkeyList but not in the database
		inListNotInDBFile := "pubkeys_in_list_not_in_db.json"
		inListNotInDBData, err := json.MarshalIndent(map[string]interface{}{
			"description": "pubkeys in pubkeyList but not in the database",
			"count":       len(inListNotInDB),
			"pubkeys":     inListNotInDB,
		}, "", "  ")
		if err != nil {
			t.Errorf("failed to serialize JSON: %v", err)
			return
		}
		err = os.WriteFile(inListNotInDBFile, inListNotInDBData, 0644)
		if err != nil {
			t.Errorf("failed to write file %s: %v", inListNotInDBFile, err)
			return
		}
		t.Logf("written to file: %s", inListNotInDBFile)

		// 2. Pubkeys in the database but not in pubkeyList
		inDBNotInListFile := "pubkeys_in_db_not_in_list.json"
		inDBNotInListData, err := json.MarshalIndent(map[string]interface{}{
			"description": "pubkeys in the database but not in pubkeyList",
			"count":       len(inDBNotInList),
			"pubkeys":     inDBNotInList,
		}, "", "  ")
		if err != nil {
			t.Errorf("failed to serialize JSON: %v", err)
			return
		}
		err = os.WriteFile(inDBNotInListFile, inDBNotInListData, 0644)
		if err != nil {
			t.Errorf("failed to write file %s: %v", inDBNotInListFile, err)
			return
		}
		t.Logf("written to file: %s", inDBNotInListFile)

		// Print some details
		if len(inListNotInDB) > 0 {
			t.Log("pubkeys in pubkeyList but not in the database:")
			for _, pubkey := range inListNotInDB {
				t.Logf("  - %s", pubkey)
			}
		}

		if len(inDBNotInList) > 0 {
			t.Log("pubkeys in the database but not in pubkeyList:")
			for i, pubkey := range inDBNotInList {
				if i < 10 { // print only the first 10 to keep the log short
					t.Logf("  - %s", pubkey)
				}
			}
			if len(inDBNotInList) > 10 {
				t.Logf("  ... %d more pubkeys (omitted)", len(inDBNotInList)-10)
			}
		}
	})
}
