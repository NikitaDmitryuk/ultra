package proxy

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { RunValidationHelper(); os.Exit(m.Run()) }
