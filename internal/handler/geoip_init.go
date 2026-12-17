package handler

import (
	"fmt"
	"net"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	requtil "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/request"
	"github.com/oschwald/geoip2-golang"
)

const geoIPDBPath = "internal/data/GeoLite2-Country.mmdb"

func init() {
	db, err := geoip2.Open(geoIPDBPath)
	if err != nil {
		log.Warnf("GeoIP DB not loaded (%s): %v", geoIPDBPath, err)
		if requtil.StrictClientGeoEnabled() {
			log.Warnf("GW_STRICT_CLIENT_GEO is on but no GeoIP DB is loaded: requests get no country")
		}
		return
	}

	requtil.CountryResolver = func(ip string) (string, error) {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return "", fmt.Errorf("invalid ip")
		}
		record, err := db.Country(parsed)
		if err != nil {
			return "", err
		}
		if record == nil || record.Country.IsoCode == "" {
			return "", nil
		}
		return record.Country.IsoCode, nil
	}

	log.Infof("GeoIP country lookup enabled with DB %s", geoIPDBPath)
	if requtil.StrictClientGeoEnabled() {
		log.Infof("GW_STRICT_CLIENT_GEO is on: the country comes only from the GeoIP lookup of the connecting address")
	}
}
