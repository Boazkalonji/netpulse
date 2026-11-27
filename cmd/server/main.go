package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"net/http"

	"netpulse/internal/protocol"
)

const TokenValide = "secret-token-123"

var (
	etatAgents = make(map[string]protocol.RapportSante)
	muAgents   sync.Mutex
)

func HandleAgent(conn net.Conn) {
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var rapport protocol.RapportSante
	err := json.NewDecoder(conn).Decode(&rapport)
	if err != nil {
		return
	}

	identique := subtle.ConstantTimeCompare([]byte(rapport.Token), []byte(TokenValide))
	if identique != 1 {
		conn.Write([]byte("Tentative d'intrusion rejetée\n"))
		return
	}

	muAgents.Lock()
	etatAgents[rapport.AgentID] = rapport
	muAgents.Unlock()

	fmt.Printf("[REÇU] Agent: %s | Cible: %s | EnLigne: %v | Latence: %dms\n",
		rapport.AgentID, rapport.Cible, rapport.EnLigne, rapport.LatenceMs)
}

func surveillerPannes() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		muAgents.Lock() 
		for id, agent := range etatAgents {
			if time.Since(agent.Horodatage) > 15*time.Second && agent.EnLigne {
				agent.EnLigne = false
				agent.MessageErr = "TIMEOUT : L'agent ne répond plus"
				etatAgents[id] = agent 
				fmt.Printf("[ALERTE PANNE] L'agent %s est HORS LIGNE !\n", id)
			}
		}
		muAgents.Unlock() 
	}
}



func demarrerDashboardWeb() {
	//  ouvres http://localhost:8080 
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "web/index.html")
	})

	
	http.HandleFunc("/api/agents", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		muAgents.Lock()
		json.NewEncoder(w).Encode(etatAgents)
		muAgents.Unlock()
	})

	fmt.Println("Dashboard Web accessible sur http://localhost:8080")
	err := http.ListenAndServe(":8080", nil)
	if err != nil {
		fmt.Printf("Erreur serveur Web : %v\n", err)
	}
}

func main() {
	const MaxAgents = 50
	jeton := make(chan struct{}, MaxAgents)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup

	certificat, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Printf("Erreur chargement certificats TLS : %v\n", err)
		os.Exit(1)
	}

	configTLS := &tls.Config{
		Certificates: []tls.Certificate{certificat},
		MinVersion:   tls.VersionTLS12,
	}

	listener, err := tls.Listen("tcp", ":8443", configTLS)
	if err != nil {
		fmt.Printf("Erreur écoute TLS : %v\n", err)
		os.Exit(1)
	}

	// Lancement du détecteur de pannes en arrière-plan
	go surveillerPannes()
	go demarrerDashboardWeb()

	// Goroutine d'acceptation des connexions
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return 
				}
				continue
			}

			select {
			case jeton <- struct{}{}:
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() { <-jeton }()
					defer c.Close()

					HandleAgent(c)
				}(conn)

			default:
				conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				conn.Write([]byte("Limite maximale de connexions atteinte\n"))
				conn.Close()
			}
		}
	}()

	fmt.Println("Serveur NetPulse TLS en écoute sur :8443 (Ctrl+C pour arrêter)")

	
	<-ctx.Done()
	fmt.Println("\nArrêt du serveur en cours...")
	listener.Close()
	wg.Wait()
	fmt.Println("Serveur arrêté .")
}