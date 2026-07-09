package main

import (
	"cogshield/monitor"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	intent := flag.String("intent", "", "Natural language description of what the agent wants to do")
	cmdStr := flag.String("cmd", "", "The command line string to run inside the sandbox")
	engine := flag.String("engine", "auto", "The sandbox engine to use (auto, seatbelt, landlock, appcontainer)")

	flag.Parse()

	if *intent == "" || *cmdStr == "" {
		fmt.Println("Usage of CogShield:")
		flag.PrintDefaults()
		fmt.Println("\nExample:")
		fmt.Println("  ./cogshield -intent \"I want to edit sandbox_poc files\" -cmd \"touch test.txt\"")
		os.Exit(1)
	}

	// Split the command string by spaces into a slice of arguments
	command := strings.Fields(*cmdStr)
	if len(command) == 0 {
		fmt.Println("Error: --cmd cannot be empty or whitespaces only")
		os.Exit(1)
	}

	err := monitor.RunSandbox(*intent, command, *engine)
	if err != nil {
		fmt.Printf("Execution failed: %v\n", err)
		os.Exit(1)
	}
}
