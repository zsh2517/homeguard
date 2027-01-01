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
	L4            *store.L4Snapshot       `json:"l4,omitempty"`
	Fallback      *store.NodeFallback     `json:"fallback,omitempty"`
	Certificates  []store.NodeCertificate `json:"certificates,omitempty"`
	ForcedSites   []int64                 `json:"forced_sites,omitempty"`
	Challenges    []httpChallenge         `json:"http_challenges,omitempty"`
	Routes        []route                 `json:"routes"`
	Authorization json.RawMessage         `json:"authorization"`
	ProxyMode     string                  `json:"proxy_mode"`
	ProxyRanges   string                  `json:"proxy_ranges,omitempty"`
}

type update struct {
	Seq      uint64    `json:"sequence"`
	Deadline time.Time `json:"lease_until"`
	Revoked  bool      `json:"revoked,omitempty"`
	Session  string    `json:"session,omitempty"`
	State    *snapshot `json:"state,omitempty"`
	Upgrade  *Upgrade  `json:"upgrade,omitempty"`
	Restart  string    `json:"restart,omitempty"`
}

type controlService interface {
	connect(grpc.ServerStream) error
	admit(context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)
	reportL4(context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)
	downloadUpgrade(grpc.ServerStream) error
	reportUpgrade(context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)
}

var serviceDescription = grpc.ServiceDesc{
	ServiceName: "homeguard.node.v1.Control", HandlerType: (*controlService)(nil), Metadata: "control.proto",
	Streams: []grpc.StreamDesc{
		{StreamName: "Connect", ClientStreams: true, ServerStreams: true, Handler: func(s any, stream grpc.ServerStream) error {
			return s.(controlService).connect(stream)
		}},
		{StreamName: "DownloadUpgrade", ServerStreams: true, Handler: func(s any, stream grpc.ServerStream) error {
			return s.(controlService).downloadUpgrade(stream)
		}},
	},
	Methods: []grpc.MethodDesc{
		nodeMethod("Admit", controlService.admit),
		nodeMethod("ReportL4", controlService.reportL4),
		nodeMethod("ReportUpgrade", controlService.reportUpgrade),
	},
}

func nodeMethod(name string, call func(controlService, context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)) grpc.MethodDesc {
	return grpc.MethodDesc{MethodName: name, Handler: func(s any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		message := new(wrapperspb.BytesValue)
		if err := decode(message); err != nil {
			return nil, err
		}
		if interceptor == nil {
			return call(s.(controlService), ctx, message)
		}
		return interceptor(ctx, message, &grpc.UnaryServerInfo{Server: s, FullMethod: ServicePrefix + name}, func(ctx context.Context, m any) (any, error) {
			return call(s.(controlService), ctx, m.(*wrapperspb.BytesValue))
		})
	}}
}
