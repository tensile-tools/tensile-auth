// Command tensile-auth-server is the tensile-auth server: the library as
// one binary that apps in any language use over HTTP. Run
// tensile-auth-server help for its commands, and see
// docs/design/server.md for its design.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"tensile.tools/auth/server"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := server.Main(ctx, server.OSEnv())
	stop()
	os.Exit(code)
}
