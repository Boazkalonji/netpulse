package protocol

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"
)


type InfoProcessus struct {
	Nom        string  `json:"nom"`
	RamPourcent float32 `json:"ram_pourcent"`
}



type RapportSante struct {
	AgentID    string    `json:"agent_id"`
	Token      string    `json:"token"`
	Cible      string    `json:"cible"`
	EnLigne    bool      `json:"en_ligne"`
	LatenceMs  int64     `json:"latence_ms"`
	MessageErr string    `json:"message_err"`
	Horodatage time.Time `json:"horodatage"`
	CodeHTTP      int     `json:"code_http"`     
	JoursAvantSSL int     `json:"jours_avant_ssl"`
	CpuPourcent   float64  `json:"cpu_pourcent"`   // Utilisation CPU globale (%)
	RamPourcent   float64  `json:"ram_pourcent"`   // Utilisation RAM globale (%)
	TopProcessus []InfoProcessus `json:"top_processus"`// RAM consommée par cette app (%) ; Nom de l'app la plus gourmande

}


var bufferPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

func EncodageJson(data any) string {
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	json.NewEncoder(buf).Encode(data)
	resultat := buf.String()
	bufferPool.Put(buf)
	return resultat
}