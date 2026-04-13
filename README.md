# Iran ASN Topology

Interactive visualization of Iran's ASN hierarchy — upstream chains, IP ranges, spoofability status, and organizational metadata for ~425 active ASNs.

## Quick Start

### Docker Compose (recommended)

```bash
docker compose up -d
```

Open [http://localhost:8080](http://localhost:8080).

### Local Development

```bash
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173).

### Production Build

```bash
npm run build
npm run preview
```

## Data Sources

bgp.he.net, RIPE NCC, IPinfo, CAIDA Spoofer, OONI, Censys.
