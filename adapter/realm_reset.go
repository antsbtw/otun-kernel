package adapter

// RealmResetter 由住宅面(realm)出站实现:App 判定掉线后只复位住宅面连接,不重启内核、
// 不关其他连接、不清 DNS 缓存。跨拨号的状态(hy2 连败改走中继的计数、会合面鉴权冷却)保留。
// 入口:Clash API POST /otun/realm/reset、libbox CommandServer.ResetRealmConnections(issue #12)。
type RealmResetter interface {
	// ResetRealm 断开当前住宅面连接与进行中的建连;下一个请求重新建连。
	// 不是住宅面出站时返回 false,什么都不做。
	ResetRealm() bool
}

// ResetRealmOutbounds 复位 manager 里的住宅面出站;tag 非空时只复位这一个。返回复位了几个。
func ResetRealmOutbounds(manager OutboundManager, tag string) int {
	if manager == nil {
		return 0
	}
	count := 0
	for _, outbound := range manager.Outbounds() {
		if tag != "" && outbound.Tag() != tag {
			continue
		}
		if resetter, ok := outbound.(RealmResetter); ok && resetter.ResetRealm() {
			count++
		}
	}
	return count
}
