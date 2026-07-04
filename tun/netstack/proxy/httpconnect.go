/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/darkit/wireguard/tun/netstack"
)

// HTTPConnectOptions 定义 HTTP CONNECT 代理选项。
type HTTPConnectOptions struct {
	// Net 是用于出站连接的虚拟栈；Dialer 为空时必须设置。
	Net *netstack.Net
	// Dialer 可覆盖默认出站拨号函数。
	Dialer ContextDialer
	// Auth 可选；若设置，则使用 HTTP Basic Auth 做代理认证。
	Auth Authenticator
}

// ServeHTTPConnect 在指定 listener 上运行 HTTP CONNECT 代理。
func ServeHTTPConnect(ctx context.Context, ln net.Listener, options HTTPConnectOptions) error {
	if ctx == nil {
		panic("nil context")
	}
	if ln == nil {
		return errors.New("proxy: nil listener")
	}
	handler, err := HTTPConnectHandler(options)
	if err != nil {
		return err
	}

	server := &http.Server{Handler: handler}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = server.Close()
		case <-done:
		}
	}()

	err = server.Serve(ln)
	if err == nil || errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

// HTTPConnectHandler 返回一个 HTTP CONNECT 代理 handler。
func HTTPConnectHandler(options HTTPConnectOptions) (http.Handler, error) {
	dialer, err := resolveDialer(options.Net, options.Dialer)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		if options.Auth != nil && !checkBasicAuth(r.Context(), r, options.Auth) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="netstack"`)
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}

		upstream, err := dialer(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(w, "connect failed", http.StatusBadGateway)
			return
		}
		defer closeConn(upstream)

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		client, _, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer closeConn(client)

		if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		pipeConns(client, upstream)
	}), nil
}

func checkBasicAuth(ctx context.Context, r *http.Request, auth Authenticator) bool {
	username, password, ok := proxyBasicAuth(r)
	if !ok {
		return false
	}
	accepted, err := auth.Authenticate(ctx, username, password)
	return err == nil && accepted
}

func proxyBasicAuth(r *http.Request) (username, password string, ok bool) {
	value := r.Header.Get("Proxy-Authorization")
	if value == "" {
		value = r.Header.Get("Authorization")
	}
	const prefix = "Basic "
	if len(value) < len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(value[len(prefix):])
	if err != nil {
		return "", "", false
	}
	user, pass, found := strings.Cut(string(decoded), ":")
	return user, pass, found
}
