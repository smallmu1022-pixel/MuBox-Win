package main

import (
	"context"
	"fmt"
)

// App holds application state and exposes methods to the frontend.
type App struct {
	ctx context.Context
}

func NewApp() *App {
	return &App{}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// Greet is a sample bound method called from frontend/dist/main.js.
func (a *App) Greet(name string) string {
	if name == "" {
		name = "MuBox"
	}
	return fmt.Sprintf("Hello %s, welcome to MuBox-Win!", name)
}
