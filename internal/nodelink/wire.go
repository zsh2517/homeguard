// Package nodelink carries node-scoped configuration and authentication RPCs
// over the control listener. Normal upstream traffic never enters this service.
package nodelink

import (
	"context"
	"encoding/json"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/store"
)

const ServicePrefix = "/homeguard.node.v1.Control/"

const (
	lease      = 15 * time.Second
	heartbeat  = 3 * time.Second
	maxMessage = 16 << 20
)

type route struct {
	Site     store.Site `json:"site"`
	Key      string     `json:"identity_key,omitempty"`
	ShowName bool       `json:"show_name,omitempty"`
}

type snapshot struct {
	Routes        []route         `json:"routes"`
	Authorization json.RawMessage `json:"authorization"`
	ProxyMode     string          `json:"proxy_mode"`
	ProxyRanges   string          `json:"proxy_ranges,omitempty"`
}

type update struct {
	Seq      uint64    `json:"sequence"`
	Deadline time.Time `json:"lease_until"`
	Revoked  bool      `json:"revoked,omitempty"`
	Session  string    `json:"session,omitempty"`
	State    *snapshot `json:"state,omitempty"`
}

type controlService interface {
	connect(grpc.ServerStream) error
	admit(context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)
}

var serviceDescription = grpc.ServiceDesc{
	ServiceName: "homeguard.node.v1.Control", HandlerType: (*controlService)(nil), Metadata: "control.proto",
	Streams: []grpc.StreamDesc{{StreamName: "Connect", ClientStreams: true, ServerStreams: true, Handler: func(s any, stream grpc.ServerStream) error {
		return s.(controlService).connect(stream)
	}}},
	Methods: []grpc.MethodDesc{{MethodName: "Admit", Handler: func(s any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		message := new(wrapperspb.BytesValue)
		if err := decode(message); err != nil {
			return nil, err
		}
		handler := s.(controlService).admit
		if interceptor == nil {
			return handler(ctx, message)
		}
		return interceptor(ctx, message, &grpc.UnaryServerInfo{Server: s, FullMethod: ServicePrefix + "Admit"}, func(ctx context.Context, m any) (any, error) { return handler(ctx, m.(*wrapperspb.BytesValue)) })
	}}},
}
