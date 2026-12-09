package main

import (
	"context"
	"errors"
)

func runServe(ctx context.Context, args []string) error {
	_ = ctx
	_ = args
	return errors.New("serve: Kubernetes mode not built yet")
}
