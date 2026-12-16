package web

import (
	"compress/gzip"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// Release builds store JS and CSS once, already compressed. Serve the
// original URLs, including for clients that do not negotiate gzip.
func serveAsset(files fs.FS) gin.HandlerFunc {
	root := http.FS(files)
	return func(c *gin.Context) {
		name := strings.TrimPrefix(c.Param("filepath"), "/")
		if !fs.ValidPath(name) || strings.HasSuffix(name, ".gz") {
			c.Status(http.StatusNotFound)
			return
		}
		f, err := root.Open(name + ".gz")
		packed := err == nil
		if !packed {
			f, err = root.Open(name)
		}
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || info.IsDir() {
			c.Status(http.StatusNotFound)
			return
		}
		c.Header("Cache-Control", "max-age=31536000")
		if packed {
			c.Header("Vary", "Accept-Encoding")
			c.Header("Content-Type", mime.TypeByExtension(path.Ext(name)))
			if !acceptsGzip(c.Request.Header.Values("Accept-Encoding")) {
				reader, err := gzip.NewReader(f)
				if err != nil {
					c.Status(http.StatusInternalServerError)
					return
				}
				defer reader.Close()
				if c.Request.Method != http.MethodHead {
					_, _ = io.Copy(c.Writer, reader)
				}
				return
			}
			c.Header("Content-Encoding", "gzip")
		}
		http.ServeContent(c.Writer, c.Request, name, time.Time{}, f)
	}
}

// An explicit gzip quality takes precedence over a wildcard.
func acceptsGzip(headers []string) bool {
	wildcard := false
	for _, header := range headers {
		for encoding := range strings.SplitSeq(header, ",") {
			name, parameter, _ := strings.Cut(encoding, ";")
			name = strings.ToLower(strings.TrimSpace(name))
			allowed := true
			if parameter = strings.TrimSpace(parameter); parameter != "" {
				q, err := strconv.ParseFloat(strings.TrimPrefix(parameter, "q="), 64)
				allowed = strings.HasPrefix(parameter, "q=") && err == nil && q > 0 && q <= 1
			}
			switch name {
			case "gzip":
				return allowed
			case "*":
				wildcard = allowed
			}
		}
	}
	return wildcard
}
