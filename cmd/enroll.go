package cmd

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/Diniboy1123/usque/models"
	"github.com/spf13/cobra"
)

var enrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Enrolls a MASQUE private key and switches mode",
	Long: "Enrolls a MASQUE private key and switches mode. Useful for ZeroTier where IPv6 address can change." +
		" Or if you just want to deploy a new key.",
	Run: func(cmd *cobra.Command, args []string) {
		if !config.ConfigLoaded {
			cmd.Println("Config not loaded. Please register first.")
			return
		}

		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			log.Fatalf("Failed to get config path: %v", err)
		}
		if configPath == "" {
			log.Fatalf("Config path is required")
		}

		deviceName, err := cmd.Flags().GetString("name")
		if err != nil {
			log.Fatalf("Failed to get device name: %v", err)
		}

		regenKey, err := cmd.Flags().GetBool("regen-key")
		if err != nil {
			log.Fatalf("Failed to get regen-key: %v", err)
		}

		keyTypeName, err := cmd.Flags().GetString("key-type")
		if err != nil {
			log.Fatalf("Failed to get key-type: %v", err)
		}
		keyType, err := internal.LookupKeyType(keyTypeName)
		if err != nil {
			log.Fatalf("%v", err)
		}

		log.Printf("Enrolling device key...")

		var (
			privKeyBytes []byte
			publicKey    []byte
		)

	retry:
		if regenKey {
			log.Printf("Regenerating key pair...")
			privKeyBytes, publicKey, err = internal.GenerateEcKeyPairFor(keyType.Name)
			if err != nil {
				log.Fatalf("Failed to generate key pair: %v", err)
			}
		} else {
			privKey, err := config.AppConfig.GetEcPrivateKey()
			if err != nil {
				log.Fatalf("Failed to get private key: %v", err)
			}

			// the existing key decides the type, --key-type only applies to new keys
			keyType, err = internal.KeyTypeOf(privKey.Curve)
			if err != nil {
				log.Fatalf("Unsupported private key in config: %v", err)
			}

			publicKey, err = x509.MarshalPKIXPublicKey(&privKey.PublicKey)
			if err != nil {
				log.Fatalf("Failed to marshal public key: %v", err)
			}

			privKeyBytes, err = x509.MarshalECPrivateKey(privKey)
			if err != nil {
				log.Fatalf("Failed to marshal private key: %v", err)
			}
		}

		keyType.WarnIfUnofficial()
		accountData, err := api.EnrollKey(config.AppConfig.ID, config.AppConfig.AccessToken, publicKey, deviceName)
		if err != nil {
			if apiErr, ok := err.(models.APIError); ok && apiErr.HasErrorCode(models.InvalidPublicKey) {
				fmt.Print("Invalid public key detected. Regenerate key? (y/n): ")

				var response string
				if _, err := fmt.Scanln(&response); err != nil {
					log.Fatalf("Failed to read user input: %v", err)
				}

				if response == "y" {
					regenKey = true
					goto retry
				} else {
					log.Fatalf("Enrollment aborted by user. %v", apiErr)
				}
			} else {
				log.Fatalf("Failed to enroll key: %v", err)
			}
		}

		log.Printf("Successful registration. Saving config...")

		h2v4 := config.AppConfig.EndpointH2V4
		if h2v4 == "" {
			h2v4 = config.DefaultEndpointH2V4
		}

		config.AppConfig = config.Config{
			PrivateKey: base64.StdEncoding.EncodeToString(privKeyBytes),
			// TODO: proper endpoint parsing in utils
			// strip :0
			EndpointV4: accountData.Config.Peers[0].Endpoint.V4[:len(accountData.Config.Peers[0].Endpoint.V4)-2],
			// strip [ from beginning and ]:0 from end
			EndpointV6:     accountData.Config.Peers[0].Endpoint.V6[1 : len(accountData.Config.Peers[0].Endpoint.V6)-3],
			EndpointH2V4:   h2v4,
			EndpointH2V6:   config.AppConfig.EndpointH2V6,
			EndpointPubKey: accountData.Config.Peers[0].PublicKey,
			ID:             accountData.ID,
			AccessToken:    config.AppConfig.AccessToken,
			IPv4:           accountData.Config.Interface.Addresses.V4,
			IPv6:           accountData.Config.Interface.Addresses.V6,
		}

		if err := config.AppConfig.SaveConfig(configPath); err != nil {
			log.Fatalf("Failed to save config: %v", err)
		}

		log.Printf("Config saved to %s", configPath)
	},
}

func init() {
	enrollCmd.Flags().StringP("name", "n", "", "Rename device a given name")
	enrollCmd.Flags().String("key-type", internal.DefaultKeyType, "key type for a regenerated key ("+internal.KeyTypeNames()+"), anything but the default is usque only, see README. An existing key keeps its type")
	enrollCmd.Flags().BoolP("regen-key", "r", false, "Regenerate the key pair")
	rootCmd.AddCommand(enrollCmd)
}
