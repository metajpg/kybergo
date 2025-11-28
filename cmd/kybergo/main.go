package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "kybergo",
	Short: "Post-Quantum Secure Tunnel",
	Long:  `Kybergo is a portable, post-quantum secure tunnel using X25519 and ML-KEM-768.`,
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
