package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
	"flag"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"

	"netpulse/internal/protocol"
)

func main() {
	serverAddr := flag.String("server", "127.0.0.1:8443", "Adresse IP:Port du serveur central")
	agentID := flag.String("id", "Serveur-Principal", "Nom unique de cette machine")
	token := flag.String("token", "secret-token-123", "Token d'authentification")
	flag.Parse()

	// Liste des services surveillés par cet agent (HTTP/HTTPS ou TCP pur)
	cibles := []string{
		"https://www.google.com",
		"https://github.com",
	}

	fmt.Println("Démarrage de l'agent NetPulse (HTTP + SSL + TCP + Système)...")

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
	}

	for range ticker.C {
		// On collecte l'état CPU/RAM une seule fois par cycle
		cpuVal, ramVal, topProcs := collecterMetriquesSysteme()

		for _, cible := range cibles {
			rapport := verifierCible(cible)
			// Clé unique par couple Agent + Cible pour le serveur central
			rapport.AgentID = fmt.Sprintf("%s [%s]", *agentID, cible)
			rapport.Token = *token
			rapport.CpuPourcent = cpuVal
			rapport.RamPourcent = ramVal
			rapport.TopProcessus = topProcs

			fmt.Printf("[%s] %s | EnLigne: %v | HTTP: %d | SSL: %dj | Latence: %dms\n",
				rapport.Horodatage.Format("15:04:05"),
				cible,
				rapport.EnLigne,
				rapport.CodeHTTP,
				rapport.JoursAvantSSL,
				rapport.LatenceMs,
			)

			conn, err := tls.Dial("tcp", *serverAddr, tlsConfig)
			if err != nil {
				fmt.Println("Serveur central injoignable, nouvelle tentative dans 5s...")
				continue
			}

			resultat := protocol.EncodageJson(rapport)
			conn.Write([]byte(resultat))
			conn.Close()
		}
	}
}

func verifierCible(cible string) protocol.RapportSante {
	debut := time.Now()

	//  URL Web (HTTP ou HTTPS)
	if strings.HasPrefix(cible, "http://") || strings.HasPrefix(cible, "https://") {
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
			},
		}

		resp, err := client.Get(cible)
		latence := time.Since(debut).Milliseconds()

		if err != nil {
			return protocol.RapportSante{
				Cible:      cible,
				EnLigne:    false,
				LatenceMs:  0,
				MessageErr: err.Error(),
				Horodatage: time.Now(),
			}
		}
		defer resp.Body.Close()

		// Calcul des jours restants avant expiration du certificat SSL
		joursSSL := -1
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			expiration := resp.TLS.PeerCertificates[0].NotAfter
			joursSSL = int(time.Until(expiration).Hours() / 24)
		}

		enLigne := resp.StatusCode >= 200 && resp.StatusCode < 400
		msgErr := ""
		if !enLigne {
			msgErr = fmt.Sprintf("Code HTTP anormal : %d", resp.StatusCode)
		}

		return protocol.RapportSante{
			Cible:         cible,
			EnLigne:       enLigne,
			LatenceMs:     latence,
			CodeHTTP:      resp.StatusCode,
			JoursAvantSSL: joursSSL,
			MessageErr:    msgErr,
			Horodatage:    time.Now(),
		}
	}

	// TCP brut (ex: base de données 127.0.0.1:5432)
	conn, err := net.DialTimeout("tcp", cible, 3*time.Second)
	latence := time.Since(debut).Milliseconds()

	if err != nil {
		return protocol.RapportSante{
			Cible:      cible,
			EnLigne:    false,
			LatenceMs:  0,
			MessageErr: err.Error(),
			Horodatage: time.Now(),
		}
	}
	conn.Close()

	return protocol.RapportSante{
		Cible:         cible,
		EnLigne:       true,
		LatenceMs:     latence,
		JoursAvantSSL: -1,
		Horodatage:    time.Now(),
	}
}

func collecterMetriquesSysteme() (float64, float64, []protocol.InfoProcessus) {
	var cpuVal float64
	if pourcents, err := cpu.Percent(0, false); err == nil && len(pourcents) > 0 {
		cpuVal = pourcents[0]
	}

	var ramVal float64
	if vMem, err := mem.VirtualMemory(); err == nil {
		ramVal = vMem.UsedPercent
	}

	var listeApps []protocol.InfoProcessus
	procs, err := process.Processes()
	if err == nil {
		for _, p := range procs {
			nom, errNom := p.Name()
			memPct, errMem := p.MemoryPercent()
			if errNom == nil && errMem == nil && memPct > 0.1 {
				listeApps = append(listeApps, protocol.InfoProcessus{
					Nom:         nom,
					RamPourcent: memPct,
				})
			}
		}

		sort.Slice(listeApps, func(i, j int) bool {
			return listeApps[i].RamPourcent > listeApps[j].RamPourcent
		})

		if len(listeApps) > 5 {
			listeApps = listeApps[:5]
		}
	}

	return cpuVal, ramVal, listeApps
}