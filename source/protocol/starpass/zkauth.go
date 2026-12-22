package starpass

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"
)

// ZKAuth 零知识认证 (客户端实现)
// 与服务端 zkauth.go 协议兼容

const (
	// ZKAuth 时间窗口（秒）
	ZKAuthTimeWindow = 120 // 允许 2 分钟的时间偏差

	// Token 长度
	ZKAuthTokenLen = 32
)

// ZKAuthToken 零知识认证令牌
type ZKAuthToken struct {
	Timestamp int64    // Unix 时间戳
	Token     [32]byte // HMAC-SHA256 令牌
}

// GenerateZKToken 生成 ZK 认证令牌
// uuid: 用户 UUID (16 bytes)
// secret: 共享密钥（可以是 UUID 本身或额外配置的密钥）
func GenerateZKToken(uuid [16]byte, secret []byte) *ZKAuthToken {
	now := time.Now().Unix()

	// 构建消息：timestamp + uuid
	msg := make([]byte, 8+16)
	binary.BigEndian.PutUint64(msg[:8], uint64(now))
	copy(msg[8:], uuid[:])

	// 计算 HMAC-SHA256
	h := hmac.New(sha256.New, secret)
	h.Write(msg)
	token := h.Sum(nil)

	result := &ZKAuthToken{
		Timestamp: now,
	}
	copy(result.Token[:], token)

	return result
}

// VerifyZKToken 验证 ZK 认证令牌
func VerifyZKToken(token *ZKAuthToken, uuid [16]byte, secret []byte) error {
	now := time.Now().Unix()

	// 检查时间窗口
	diff := now - token.Timestamp
	if diff < -ZKAuthTimeWindow || diff > ZKAuthTimeWindow {
		return fmt.Errorf("token expired: time diff %d seconds", diff)
	}

	// 重新计算 HMAC
	msg := make([]byte, 8+16)
	binary.BigEndian.PutUint64(msg[:8], uint64(token.Timestamp))
	copy(msg[8:], uuid[:])

	h := hmac.New(sha256.New, secret)
	h.Write(msg)
	expected := h.Sum(nil)

	// 使用恒定时间比较防止时序攻击
	if !hmac.Equal(token.Token[:], expected) {
		return fmt.Errorf("invalid token")
	}

	return nil
}

// EncodeZKToken 编码 ZK 令牌到字节数组
func EncodeZKToken(token *ZKAuthToken) []byte {
	buf := make([]byte, 8+32)
	binary.BigEndian.PutUint64(buf[:8], uint64(token.Timestamp))
	copy(buf[8:], token.Token[:])
	return buf
}

// DecodeZKToken 从字节数组解码 ZK 令牌
func DecodeZKToken(data []byte) (*ZKAuthToken, error) {
	if len(data) < 40 {
		return nil, fmt.Errorf("invalid token length: %d", len(data))
	}

	token := &ZKAuthToken{
		Timestamp: int64(binary.BigEndian.Uint64(data[:8])),
	}
	copy(token.Token[:], data[8:40])

	return token, nil
}

// BuildZKAuthAddons 构建 ZKAuth Addon 数据
// 用于在 StarPass 协议的 Addons 字段中携带 ZKAuth 信息
func BuildZKAuthAddons(uuid [16]byte, secret []byte) []byte {
	token := GenerateZKToken(uuid, secret)

	// 格式: "zkauth:" + timestamp(8bytes) + token(32bytes)
	marker := []byte("zkauth:")
	tokenData := EncodeZKToken(token)

	result := make([]byte, len(marker)+len(tokenData))
	copy(result, marker)
	copy(result[len(marker):], tokenData)

	return result
}

// ParseZKAuthFromAddons 从 Addons 中解析 ZKAuth 数据
func ParseZKAuthFromAddons(addons []byte) (*ZKAuthToken, error) {
	marker := []byte("zkauth:")
	idx := -1

	// 搜索标记
	for i := 0; i <= len(addons)-len(marker); i++ {
		match := true
		for j := 0; j < len(marker); j++ {
			if addons[i+j] != marker[j] {
				match = false
				break
			}
		}
		if match {
			idx = i + len(marker)
			break
		}
	}

	if idx < 0 || idx+40 > len(addons) {
		return nil, fmt.Errorf("zkauth data not found in addons")
	}

	return DecodeZKToken(addons[idx : idx+40])
}
