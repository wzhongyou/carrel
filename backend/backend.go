// Package backend defines the isolation backend SPI (Service Provider Interface).
package backend

import (
	"context"

	"github.com/wzhongyou/carrel/types"
)

// Backend is the isolation backend interface.
type Backend interface {
	Prepare(ctx context.Context, workspace, tempDir string) (interface{}, error)
	Run(ctx context.Context, handle interface{}, cmd types.Command) (types.Result, error)
	Destroy(ctx context.Context, handle interface{}) error
}
