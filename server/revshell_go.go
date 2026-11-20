package main

import (
	"fmt"
	"net"
	"time"
)

func main() {
	conn, err := net.Dial("tcp", "192.168.0.104:4444")
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	for i := 0; i < 5; i++ {
		fmt.Fprintf(conn, "Test message %d\n", i)
		time.Sleep(time.Second)
	}
}
