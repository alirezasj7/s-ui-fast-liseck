package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/alireza0/s-ui/core/protocol/fastliseck"
	"github.com/alireza0/s-ui/service"
	"github.com/alireza0/s-ui/util/common"

	"github.com/gin-gonic/gin"
)

type APIHandler struct {
	ApiService
	apiv2 *APIv2Handler
}

func NewAPIHandler(g *gin.RouterGroup, a2 *APIv2Handler) {
	a := &APIHandler{
		apiv2: a2,
	}
	a.initRouter(g)
}

func (a *APIHandler) initRouter(g *gin.RouterGroup) {
	g.Use(func(c *gin.Context) {
		path := c.Request.URL.Path
		if !strings.HasSuffix(path, "login") && !strings.HasSuffix(path, "logout") {
			checkLogin(c)
		}
	})
	g.POST("/:postAction", a.postHandler)
	g.GET("/:getAction", a.getHandler)
}

func (a *APIHandler) postHandler(c *gin.Context) {
	loginUser := GetLoginUser(c)
	action := c.Param("postAction")

	switch action {
	case "login":
		a.ApiService.Login(c)
	case "changePass":
		a.ApiService.ChangePass(c)
	case "save":
		a.ApiService.Save(c, loginUser)
	case "restartApp":
		a.ApiService.RestartApp(c)
	case "restartSb":
		a.ApiService.RestartSb(c)
	case "maintenance":
		a.ApiService.SetMaintenance(c)
	case "resetTraffic":
		a.ApiService.ResetTraffic(c)
	case "linkConvert":
		a.ApiService.LinkConvert(c)
	case "subConvert":
		a.ApiService.SubConvert(c)
	case "importdb":
		a.ApiService.ImportDb(c)
	case "addToken":
		a.ApiService.AddToken(c)
		a.apiv2.ReloadTokens()
	case "deleteToken":
		a.ApiService.DeleteToken(c)
		a.apiv2.ReloadTokens()
	case "closeSessions":
		a.ApiService.CloseSessions(c)
	case "update":
		a.ApiService.Upgrade(c)
	case "getCertPing":
		a.ApiService.GetCertPing(c)
	default:
		jsonMsg(c, "failed", common.NewError("unknown action: ", action))
	}
}

func (a *APIHandler) getHandler(c *gin.Context) {
	action := c.Param("getAction")

	switch action {
	case "logout":
		a.ApiService.Logout(c)
	case "masque", "device-masque":
		c.Header("Cache-Control", "no-store")
		client, clientErr := strconv.ParseUint(c.Query("client"), 10, 32)
		inbound, inboundErr := strconv.ParseUint(c.Query("inbound"), 10, 32)
		if clientErr != nil || inboundErr != nil || client == 0 || inbound == 0 {
			c.String(http.StatusBadRequest, "invalid client or inbound")
			return
		}
		loadProfile := a.InboundService.MasqueProfile
		if action == "device-masque" {
			loadProfile = a.InboundService.MasqueDeviceProfile
		}
		profile, err := loadProfile(uint(client), uint(inbound))
		if errors.Is(err, service.ErrMasqueDeviceTLS) {
			c.String(http.StatusUnprocessableEntity, err.Error())
			return
		}
		if err != nil {
			c.String(http.StatusNotFound, "MASQUE profile unavailable")
			return
		}
		suffix := strconv.FormatUint(client, 10) + "-" + strconv.FormatUint(inbound, 10)
		if action == "device-masque" {
			c.Header("Content-Disposition", "attachment; filename=H2-client-"+suffix+".masque")
			c.Data(http.StatusOK, "application/octet-stream", profile)
			return
		}
		c.Header("Content-Disposition", "attachment; filename=masque-"+suffix+".json")
		c.Data(http.StatusOK, "application/json", profile)
	case "fast-liseck":
		c.Header("Cache-Control", "no-store")
		client, clientErr := strconv.ParseUint(c.Query("client"), 10, 32)
		inbound, inboundErr := strconv.ParseUint(c.Query("inbound"), 10, 32)
		if clientErr != nil || inboundErr != nil || client == 0 || inbound == 0 {
			c.String(http.StatusBadRequest, "invalid client or inbound")
			return
		}
		device, deviceErr := strconv.ParseUint(c.DefaultQuery("device", "1"), 10, 8)
		padding, paddingErr := strconv.Atoi(c.DefaultQuery("padding", strconv.Itoa(fastliseck.DefaultPaddingSize)))
		if deviceErr != nil || device == 0 || device > fastliseck.MaxDevices || paddingErr != nil || !fastliseck.ValidPaddingSize(padding) {
			c.String(http.StatusBadRequest, "invalid device or UDP padding size")
			return
		}
		profile, err := a.InboundService.FastLiseckDeviceProfile(uint(client), uint(inbound), uint8(device), padding)
		if err != nil {
			c.String(http.StatusNotFound, "Fast Liseck profile unavailable")
			return
		}
		filename := "Fast-Liseck-" + strconv.FormatUint(client, 10) + "-" + strconv.FormatUint(inbound, 10)
		if device > 1 {
			filename += "-device-" + strconv.FormatUint(device, 10)
		}
		c.Header("Content-Disposition", "attachment; filename="+filename+".conf")
		c.Data(http.StatusOK, "application/octet-stream", profile)
	case "load":
		a.ApiService.LoadData(c)
	case "inbounds", "outbounds", "endpoints", "services", "tls", "clients", "config":
		err := a.ApiService.LoadPartialData(c, []string{action})
		if err != nil {
			jsonMsg(c, action, err)
		}
		return
	case "users":
		a.ApiService.GetUsers(c)
	case "settings":
		a.ApiService.GetSettings(c)
	case "stats":
		a.ApiService.GetStats(c)
	case "status":
		a.ApiService.GetStatus(c)
	case "onlines":
		a.ApiService.GetOnlines(c)
	case "sessions":
		a.ApiService.GetSessions(c)
	case "logs":
		a.ApiService.GetLogs(c)
	case "changes":
		a.ApiService.CheckChanges(c)
	case "keypairs":
		a.ApiService.GetKeypairs(c)
	case "checkUpdate":
		a.ApiService.CheckUpdate(c)
	case "getdb":
		a.ApiService.GetDb(c)
	case "tokens":
		a.ApiService.GetTokens(c)
	case "singbox-config":
		a.ApiService.GetSingboxConfig(c)
	case "checkOutbound":
		a.ApiService.GetCheckOutbound(c)
	default:
		jsonMsg(c, "failed", common.NewError("unknown action: ", action))
	}
}
