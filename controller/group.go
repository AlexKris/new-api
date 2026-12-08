package controller

import (
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"

	"github.com/gin-gonic/gin"
)

func GetGroups(c *gin.Context) {
	groupNames := setting.GetAllRegisteredGroupNames()
	if len(groupNames) == 0 {
		groupNames = make([]string, 0)
		for groupName := range ratio_setting.GetGroupRatioCopy() {
			groupNames = append(groupNames, groupName)
		}
		slices.Sort(groupNames)
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    groupNames,
	})
}

func GetUserGroups(c *gin.Context) {
	usableGroups := make(map[string]map[string]any)
	userId := c.GetInt("id")
	userGroup, _ := model.GetUserGroup(userId, false)
	isRoot := c.GetInt("role") == common.RoleRootUser
	userUsableGroups := service.GetUserUsableGroups(userGroup)
	for groupName := range ratio_setting.GetGroupRatioCopy() {
		if desc, ok := userUsableGroups[groupName]; ok {
			if desc == "" {
				desc = setting.GetGroupDescription(groupName)
			}
			usableGroups[groupName] = map[string]any{
				"ratio": service.GetUserGroupRatio(userGroup, groupName),
				"desc":  desc,
			}
		} else if isRoot {
			usableGroups[groupName] = map[string]any{
				"ratio": service.GetUserGroupRatio(userGroup, groupName),
				"desc":  setting.GetGroupDescription(groupName),
			}
		}
	}
	if _, ok := userUsableGroups["auto"]; ok || (isRoot && len(setting.GetAutoGroups()) > 0) {
		usableGroups["auto"] = map[string]any{
			"ratio": "auto",
			"desc":  setting.GetGroupDescription("auto"),
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    usableGroups,
	})
}

func GetManageGroups(c *gin.Context) {
	overview, err := model.GetServiceGroupOverview()
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, overview)
}

func CreateManageGroup(c *gin.Context) {
	var input model.ServiceGroupUpsertInput
	if err := common.DecodeJson(c.Request.Body, &input); err != nil {
		common.ApiErrorT(c, "Invalid parameter")
		return
	}
	created, err := model.CreateServiceGroup(input)
	if err != nil {
		if errors.Is(err, model.ErrServiceGroupDuplicate) {
			common.ApiErrorT(c, "Group name already exists")
			return
		}
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, created)
}

func UpdateManageGroup(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiErrorT(c, "Invalid group ID")
		return
	}
	var input model.ServiceGroupUpsertInput
	if err := common.DecodeJson(c.Request.Body, &input); err != nil {
		common.ApiErrorT(c, "Invalid parameter")
		return
	}
	updated, err := model.UpdateServiceGroup(id, input)
	if err != nil {
		switch {
		case errors.Is(err, model.ErrServiceGroupNotFound):
			common.ApiErrorT(c, "Group not found")
		case errors.Is(err, model.ErrServiceGroupDuplicate):
			common.ApiErrorT(c, "Group name already exists")
		case errors.Is(err, model.ErrServiceGroupProtected):
			common.ApiErrorT(c, "The default group name cannot be changed")
		default:
			common.ApiError(c, err)
		}
		return
	}
	common.ApiSuccess(c, updated)
}

func UpdateManageAutoGroups(c *gin.Context) {
	var input model.AutoGroupGlobalSettingsInput
	if err := common.DecodeJson(c.Request.Body, &input); err != nil {
		common.ApiErrorT(c, "Invalid parameter")
		return
	}
	overview, err := model.UpdateAutoGroupSettings(input)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, overview)
}

func DeleteManageGroup(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiErrorT(c, "Invalid group ID")
		return
	}
	var migrateTo *int
	if rawTarget := c.Query("migrate_to"); rawTarget != "" {
		tid, parseErr := strconv.Atoi(rawTarget)
		if parseErr != nil || tid <= 0 {
			common.ApiErrorT(c, "Invalid target group ID")
			return
		}
		migrateTo = &tid
	}
	if err := model.DeleteServiceGroup(id, migrateTo); err != nil {
		var inUseErr *model.ServiceGroupInUseError
		switch {
		case errors.As(err, &inUseErr):
			c.JSON(http.StatusConflict, gin.H{
				"success": false,
				"code":    "GROUP_IN_USE",
				"message": "Group is still referenced by active resources. Select a target group to migrate references before deleting.",
				"data":    inUseErr.Counts,
			})
		case errors.Is(err, model.ErrServiceGroupProtected):
			common.ApiErrorT(c, "The default group cannot be deleted")
		case errors.Is(err, model.ErrServiceGroupNotFound):
			common.ApiErrorT(c, "Group not found")
		default:
			common.ApiError(c, err)
		}
		return
	}
	common.ApiSuccess(c, nil)
}
