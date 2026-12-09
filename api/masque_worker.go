package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/alireza0/s-ui/service"
	"github.com/gin-gonic/gin"
)

func getMasqueWorker(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	settings, err := (service.MasqueWorkerService{}).Settings()
	jsonObj(c, settings, err)
}

func deployMasqueWorker(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	var req service.MasqueWorkerDeployment
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonObj(c, nil, errors.New("invalid MASQUE Worker deployment settings"))
		return
	}
	settings, err := (service.MasqueWorkerService{}).Deploy(c.Request.Context(), req)
	jsonObj(c, settings, err)
}

func masqueWorkerLink(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var req struct {
		Client  uint `json:"client" binding:"required"`
		Inbound uint `json:"inbound" binding:"required"`
		Days    int  `json:"days" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonObj(c, nil, errors.New("select a client, MASQUE inbound and link validity"))
		return
	}
	link, err := (service.MasqueWorkerService{}).Link(req.Client, req.Inbound, req.Days)
	jsonObj(c, link, err)
}

// MasqueWorkerProfile serves only requests carrying both the Worker binding
// secret and a signed profile ticket.
func MasqueWorkerProfile(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header(service.MasqueWorkerOriginHeader, "1")
	ticket, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	originKey := c.GetHeader("X-Masque-Worker")
	if !ok || ticket == "" || originKey == "" {
		c.Status(http.StatusNotFound)
		return
	}
	profile, err := (service.MasqueWorkerService{}).Profile(originKey, ticket)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Data(http.StatusOK, "application/json", profile)
}
