package web

import (
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/gin-gonic/gin"
)

func TestPackedAssets(t *testing.T) {
	var packed bytes.Buffer
	body := []byte("console.log(1)")
	w := gzip.NewWriter(&packed)
	w.Write(body)
	w.Close()
	assets := fstest.MapFS{
		"app.js.gz": {Data: packed.Bytes()},
		"raw.js":    {Data: body},
	}
	router := gin.New()
	router.GET("/panel/assets/*filepath", serveAsset(assets))
	router.HEAD("/panel/assets/*filepath", serveAsset(assets))
	for _, tc := range []struct {
		method, path, accept, encoding string
		status                         int
		want                           []byte
	}{
		{"GET", "app.js", "gzip, br", "gzip", 200, packed.Bytes()},
		{"GET", "app.js", "gzip;q=0", "", 200, body},
		{"GET", "app.js", "gzip;q=0.4", "gzip", 200, packed.Bytes()},
		{"GET", "app.js", "gzip;q=0, *;q=1", "", 200, body},
		{"GET", "app.js", "*;q=0.5", "gzip", 200, packed.Bytes()},
		{"GET", "app.js", "", "", 200, body},
		{"HEAD", "app.js", "gzip", "gzip", 200, nil},
		{"GET", "raw.js", "gzip", "", 200, body},
		{"GET", "app.js.gz", "", "", 404, nil},
		{"GET", "../app.js", "", "", 404, nil},
		{"GET", "missing.js", "", "", 404, nil},
	} {
		req := httptest.NewRequest(tc.method, "/panel/assets/"+tc.path, nil)
		req.Header.Set("Accept-Encoding", tc.accept)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != tc.status || !bytes.Equal(tc.want, res.Body.Bytes()) || res.Header().Get("Content-Encoding") != tc.encoding {
			t.Fatalf("%s %s (%s): %d %v", tc.method, tc.path, tc.accept, res.Code, res.Header())
		}
		if tc.path == "app.js" && res.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatal("missing Vary")
		}
	}
}
