package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fog_hua/agy-switcher/internal/platform"
)

func main() {
	cmd, err := ParseCommand(os.Args[1:])
	if err != nil {
		writeError(err.Error())
		os.Exit(1)
	}
	if cmd.Kind == CmdHelp {
		fmt.Println(helpText)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	engine, err := platform.NewLiveEngine(writeProgress)
	if err != nil {
		writeError(err.Error())
		os.Exit(1)
	}

	exec := NewCLIExecutor(engine, writeProgress)
	out, err := exec.Run(ctx, cmd)
	if err != nil {
		writeError(err.Error())
		os.Exit(1)
	}
	fmt.Println(out)
}
