#!/usr/bin/env bash
# Generates the MPC relay gRPC stubs (signer/mpcproto) from proto/strangelove/horcrux/mpc.proto.
#
# Unlike the other horcrux protos (which use buf + the gocosmos/gogoproto plugin), the MPC relay
# uses the upstream google.golang.org/protobuf plugins so its generated package is independent of
# the gogo-based signer/proto package. The grpc plugin is pinned to v1.3.0 to match the grpc
# version horcrux depends on (newer plugins emit SupportPackageIsVersion9 / grpc.StaticMethod,
# which require a newer grpc runtime than is vendored here).
set -euo pipefail

cd "$(dirname "$0")/.."

TMPBIN="$(mktemp -d)"
trap 'rm -rf "$TMPBIN"' EXIT

GOBIN="$TMPBIN" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.31.0
GOBIN="$TMPBIN" go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.3.0

PATH="$TMPBIN:$PATH" protoc \
  --proto_path=proto/strangelove/horcrux \
  --go_out=. --go_opt=module=github.com/strangelove-ventures/horcrux/v3 \
  --go-grpc_out=. --go-grpc_opt=module=github.com/strangelove-ventures/horcrux/v3 \
  proto/strangelove/horcrux/mpc.proto

echo "Generated signer/mpcproto from mpc.proto"
