package main

import (
	"fmt"
	"os"

	"github.com/NikitaDmitryuk/ultra/internal/db/migrations"
)

func main() {
	max, err := migrations.Max()
	if err != nil {
		fmt.Fprintln(os.Stderr, "release manifest:", err)
		os.Exit(1)
	}
	fmt.Println(max)
}
