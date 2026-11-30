package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func GetConsole() {
	reader := bufio.NewReader(os.Stdin)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	inputChan := make(chan string)

	go func() {
		for {
			input, err := reader.ReadString('\n')
			if err != nil {
				close(inputChan)
				return
			}

			inputChan <- input
		}
	}()

	fmt.Println("shell v1.0")

	for {
		fmt.Print("C2> ")

		select {
		case <-sigChan:
			fmt.Println()
			continue

		case input, ok := <-inputChan:
			if !ok {
				return
			}

			input = strings.TrimSpace(input)

			if input == "" {
				continue
			}

			args := strings.Fields(input)

			switch args[0] {
			case "help":
				fmt.Println("help - Show commands")
				fmt.Println("clear - Clear terminal")
				fmt.Println("exit - Exit shell")

			case "clear":
				fmt.Print("\033[2J\033[H")

			case "exit":
				fmt.Println("Bye!")
				return

			default:
				fmt.Println("Unknown command:", args[0])
			}
		}
	}
}
