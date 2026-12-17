package main

import (
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/auth"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/cron"
	_ "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/handler"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	// plug in Caddy modules here
	_ "github.com/caddy-dns/cloudflare" // import the Cloudflare DNS module
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() {
	internal.InitDB()
	auth.Init()
	repo.InitActivityRedis()
	cron.InitUpdateEnvTask()
	// Start the Caddy CLI
	caddycmd.Main()
}
