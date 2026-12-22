package config

import (
	"os"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestMain(m *testing.M) { proxy.RunValidationHelper(); os.Exit(m.Run()) }
