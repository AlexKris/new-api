package service

import (
	"testing"

	"github.com/QuantumNous/new-api/model"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestGetManagedGroupScopeFiltersReservedAndCaseDuplicateLegacyRows(t *testing.T) {
	previousDB := model.DB
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.GroupManagerScope{}))
	model.DB = db
	t.Cleanup(func() {
		model.DB = previousDB
		sqlDB, dbErr := db.DB()
		if dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	require.NoError(t, db.Create(&[]model.GroupManagerScope{
		{UserId: 1, GroupName: "auto"},
		{UserId: 1, GroupName: "project"},
		{UserId: 1, GroupName: "Project"},
		{UserId: 1, GroupName: "other"},
	}).Error)

	groups, err := GetManagedGroupScope(1)
	require.NoError(t, err)
	assert.Equal(t, []string{"Project", "other"}, groups)
}
