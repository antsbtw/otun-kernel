package clashapi

import (
	"net/http"

	"github.com/sagernet/sing-box/adapter"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

// otunRealmRouter:POST /otun/realm/reset[?outbound=<tag>]
// 只复位住宅面出站(issue #12 方案 A):不关其他连接、不清 DNS 缓存,
// 连败改走中继的计数、会合面鉴权冷却保留。给 Windows 进程模式用,替代 DELETE /connections。
// 复位了至少一个返回 204;没有住宅面出站(或 tag 不对)返回 404。
func otunRealmRouter(outboundManager adapter.OutboundManager) http.Handler {
	r := chi.NewRouter()
	r.Post("/reset", func(w http.ResponseWriter, r *http.Request) {
		if adapter.ResetRealmOutbounds(outboundManager, r.URL.Query().Get("outbound")) == 0 {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("no realm outbound to reset"))
			return
		}
		render.NoContent(w, r)
	})
	return r
}
