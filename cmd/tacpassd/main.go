package main

import (
	"log"

	"github.com/tacenva/tacpassd/app"
)

func main() {
	if err := app.Run(false); err != nil {
		log.Fatal(err)
	}
}
