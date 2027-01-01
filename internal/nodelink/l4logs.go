package nodelink

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/l4log"
)

type l4Writer func(context.Context, int64, []l4log.Entry) error

// ConfigureL4Logs is called before accepting any control RPCs.
func (s *Server) ConfigureL4Logs(write l4Writer) { s.writeL4 = write }

func (s *Server) reportL4(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	id, err := s.sessionNode(ctx)
	if err != nil {
		return nil, err
	}
	if s.writeL4 == nil {
		return nil, status.Error(codes.Unimplemented, "connection log unavailable")
	}
	invalid := status.Error(codes.InvalidArgument, "invalid connection log batch")
	if len(req.Value) > 3<<20 {
		return nil, invalid
	}
	dec := json.NewDecoder(bytes.NewReader(req.Value))
	dec.DisallowUnknownFields()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, invalid
	}
	batch := make([]l4log.Entry, 0, l4log.BatchLimit)
	for dec.More() {
		var e l4log.Entry
		if len(batch) >= l4log.BatchLimit || dec.Decode(&e) != nil || e.Validate() != nil {
			return nil, invalid
		}
		batch = append(batch, e)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') || len(batch) == 0 || dec.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	if err = s.writeL4(ctx, id, batch); err != nil {
		return nil, status.Error(codes.Unavailable, "could not append connection logs")
	}
	return wrapperspb.Bytes(nil), nil
}

func (c *Client) SendL4Logs(ctx context.Context, events []l4log.Entry) error {
	data, err := json.Marshal(events)
	if err != nil {
		return err
	}
	_, err = c.sessionRPC(ctx, "ReportL4", data)
	return err
}
