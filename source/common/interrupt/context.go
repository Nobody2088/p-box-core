package interrupt

import "context"

type contextKeyIsExternalConnection struct{}

// 🔥 P-Box 魔改: 保护连接的 context key（如 DNS 连接）
type contextKeyIsProtectedConnection struct{}

func ContextWithIsExternalConnection(ctx context.Context, isExternal bool) context.Context {
	return context.WithValue(ctx, contextKeyIsExternalConnection{}, isExternal)
}

func IsExternalConnectionFromContext(ctx context.Context) bool {
	isExternal, _ := ctx.Value(contextKeyIsExternalConnection{}).(bool)
	return isExternal
}

// 🔥 P-Box 魔改: 标记连接为受保护的（Failover 切换时不中断）
func ContextWithIsProtectedConnection(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKeyIsProtectedConnection{}, true)
}

// 🔥 P-Box 魔改: 检查连接是否受保护
func IsProtectedConnectionFromContext(ctx context.Context) bool {
	return ctx.Value(contextKeyIsProtectedConnection{}) != nil
}
