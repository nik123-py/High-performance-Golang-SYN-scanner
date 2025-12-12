package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Configuration
type Config struct {
	Device      string
	TargetIP    string
	LocalIP     string
	PortStart   int
	PortEnd     int
	WorkerCount int
	Timeout     time.Duration
}

// Scanner handles the SYN scan
type Scanner struct {
	config      Config
	handle      *pcap.Handle
	results     chan PortResult
	openPorts   []int
	mu          sync.Mutex
	wg          sync.WaitGroup
}

// PortResult represents the result of scanning a port
type PortResult struct {
	Port    int
	Status  string
	Message string
}

// NewScanner creates a new scanner instance
func NewScanner(config Config) (*Scanner, error) {
	handle, err := pcap.OpenLive(config.Device, 65536, false, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("error opening device %s: %w (are you running as admin/root?)", config.Device, err)
	}

	// Set BPF filter to only capture TCP packets from target
	filter := fmt.Sprintf("tcp and src host %s", config.TargetIP)
	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("error setting BPF filter: %w", err)
	}

	return &Scanner{
		config:    config,
		handle:    handle,
		results:   make(chan PortResult, 1000),
		openPorts: make([]int, 0),
	}, nil
}

// Close cleans up resources
func (s *Scanner) Close() {
	if s.handle != nil {
		s.handle.Close()
	}
	close(s.results)
}

// GetMACAddress retrieves the MAC address for an IP using ARP
func GetMACAddress(ip net.IP, device string) (net.HardwareAddr, error) {
	// Try to get from ARP table first
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	// Find the interface
	var targetInterface *net.Interface
	for _, iface := range ifaces {
		if iface.Name == device {
			targetInterface = &iface
			break
		}
	}

	if targetInterface == nil {
		return nil, fmt.Errorf("interface %s not found", device)
	}

	// Get local MAC
	localMAC := targetInterface.HardwareAddr

	// For same subnet, we can use ARP
	// For gateway/remote IPs, we need to send ARP request
	// Simplified: try to get from system ARP cache or use gateway MAC
	// In production, you'd implement full ARP request/response

	// Check if it's on the same network
	localAddrs, err := targetInterface.Addrs()
	if err != nil {
		return nil, err
	}

	for _, addr := range localAddrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.Contains(ip) {
				// Same subnet - try ARP
				mac, err := resolveARP(ip, targetInterface)
				if err == nil {
					return mac, nil
				}
			}
		}
	}

	// Default: use gateway MAC (router MAC)
	// In a real implementation, you'd query the routing table
	// For now, return a broadcast MAC as fallback
	return net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, nil
}

// resolveARP attempts to resolve IP to MAC using ARP
func resolveARP(ip net.IP, iface *net.Interface) (net.HardwareAddr, error) {
	// This is a simplified version
	// Full implementation would:
	// 1. Send ARP request packet
	// 2. Wait for ARP response
	// 3. Extract MAC from response

	// For now, check system ARP table (works on Linux/Unix)
	// On Windows, this would need different approach
	return nil, fmt.Errorf("ARP resolution not fully implemented - using fallback")
}

// Start begins the scan
func (s *Scanner) Start(ctx context.Context) error {
	fmt.Printf("[*] Starting SYN scan on %s\n", s.config.TargetIP)
	fmt.Printf("[*] Scanning ports %d-%d with %d workers\n", s.config.PortStart, s.config.PortEnd, s.config.WorkerCount)

	// Get MAC addresses
	localIP := net.ParseIP(s.config.LocalIP)
	targetIP := net.ParseIP(s.config.TargetIP)

	srcMAC, err := getInterfaceMAC(s.config.Device)
	if err != nil {
		return fmt.Errorf("error getting source MAC: %w", err)
	}

	dstMAC, err := GetMACAddress(targetIP, s.config.Device)
	if err != nil {
		log.Printf("[!] Warning: Could not resolve target MAC, using broadcast: %v", err)
		dstMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}

	fmt.Printf("[*] Source MAC: %s\n", srcMAC)
	fmt.Printf("[*] Target MAC: %s\n", dstMAC)

	// Start listener
	s.wg.Add(1)
	go s.listener(ctx)

	// Start workers
	ports := make(chan int, 100)
	for w := 0; w < s.config.WorkerCount; w++ {
		s.wg.Add(1)
		go s.worker(w, ports, localIP, targetIP, srcMAC, dstMAC)
	}

	// Feed ports to workers
	go func() {
		defer close(ports)
		for p := s.config.PortStart; p <= s.config.PortEnd; p++ {
			select {
			case ports <- p:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Wait for workers to finish
	s.wg.Wait()

	// Give listener time to catch late replies
	time.Sleep(2 * time.Second)

	return nil
}

// listener monitors the network for SYN-ACK responses
func (s *Scanner) listener(ctx context.Context) {
	defer s.wg.Done()

	packetSource := gopacket.NewPacketSource(s.handle, s.handle.LinkType())
	packetSource.DecodeOptions = gopacket.DecodeOptions{Lazy: true, NoCopy: true}

	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-packetSource.Packets():
			if packet == nil {
				return
			}

			if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
				tcp, _ := tcpLayer.(*layers.TCP)

				// SYN-ACK = Port is OPEN
				if tcp.SYN && tcp.ACK {
					port := int(tcp.SrcPort)
					s.mu.Lock()
					// Check if we already reported this port
					found := false
					for _, p := range s.openPorts {
						if p == port {
							found = true
							break
						}
					}
					if !found {
						s.openPorts = append(s.openPorts, port)
						fmt.Printf("\r[+] Port %d is OPEN (SYN-ACK received)\n", port)
					}
					s.mu.Unlock()
				}

				// RST = Port is CLOSED (we don't report closed ports to reduce noise)
				// if tcp.RST {
				// 	fmt.Printf("[-] Port %d is CLOSED (RST received)\n", tcp.SrcPort)
				// }
			}
		}
	}
}

// worker sends SYN packets for assigned ports
func (s *Scanner) worker(workerID int, ports <-chan int, localIP, targetIP net.IP, srcMAC, dstMAC net.HardwareAddr) {
	defer s.wg.Done()

	// Pre-build layers that don't change
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	ip := &layers.IPv4{
		SrcIP:    localIP,
		DstIP:    targetIP,
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		Flags:    layers.IPv4DontFragment,
	}

	// TCP layer - unique source port per worker to avoid collisions
	baseSrcPort := 54321 + (workerID * 1000)
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(baseSrcPort),
		Window:  14600,
		SYN:     true,
		Seq:     uint32(time.Now().UnixNano() & 0xFFFFFFFF),
	}

	tcp.SetNetworkLayerForChecksum(ip)

	// Serialization buffer and options
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	// Process ports from channel
	for port := range ports {
		// Update destination port
		tcp.DstPort = layers.TCPPort(port)
		tcp.Seq++ // Increment sequence number

		// Clear buffer and serialize
		buf.Clear()
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
			log.Printf("[!] Error serializing packet for port %d: %v", port, err)
			continue
		}

		// Send packet
		if err := s.handle.WritePacketData(buf.Bytes()); err != nil {
			log.Printf("[!] Error sending packet for port %d: %v", port, err)
			continue
		}

		// Small delay to prevent overwhelming the network
		time.Sleep(10 * time.Microsecond)
	}
}

// getInterfaceMAC retrieves the MAC address of a network interface
func getInterfaceMAC(device string) (net.HardwareAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == device {
			return iface.HardwareAddr, nil
		}
	}

	return nil, fmt.Errorf("interface %s not found", device)
}

// PrintResults displays the scan results
func (s *Scanner) PrintResults() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.openPorts) == 0 {
		fmt.Println("\n[*] No open ports found")
		return
	}

	fmt.Printf("\n[*] Scan Results: %d open port(s) found\n", len(s.openPorts))
	for _, port := range s.openPorts {
		fmt.Printf("    [+] %d/tcp OPEN\n", port)
	}
}

func main() {
	// Command line flags
	device := flag.String("i", "eth0", "Network interface (e.g., eth0, wlan0, Ethernet)")
	target := flag.String("t", "", "Target IP address (required)")
	local := flag.String("l", "", "Local IP address (required)")
	startPort := flag.Int("p", 1, "Start port")
	endPort := flag.Int("P", 1024, "End port")
	workers := flag.Int("w", 100, "Number of worker goroutines")
	timeout := flag.Duration("timeout", 30*time.Second, "Scan timeout")
	flag.Parse()

	// Validate required flags
	if *target == "" || *local == "" {
		fmt.Println("Error: Target IP (-t) and Local IP (-l) are required")
		fmt.Println("\nUsage:")
		flag.PrintDefaults()
		fmt.Println("\nExample:")
		fmt.Println("  sudo ./scanner -i eth0 -t 192.168.1.1 -l 192.168.1.15 -p 1 -P 1000 -w 100")
		return
	}

	// Validate IPs
	if net.ParseIP(*target) == nil {
		log.Fatal("Error: Invalid target IP address")
	}
	if net.ParseIP(*local) == nil {
		log.Fatal("Error: Invalid local IP address")
	}

	// Create config
	config := Config{
		Device:      *device,
		TargetIP:    *target,
		LocalIP:     *local,
		PortStart:   *startPort,
		PortEnd:     *endPort,
		WorkerCount: *workers,
		Timeout:     *timeout,
	}

	// Create scanner
	scanner, err := NewScanner(config)
	if err != nil {
		log.Fatal(err)
	}
	defer scanner.Close()

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
	defer cancel()

	// Start scan
	start := time.Now()
	if err := scanner.Start(ctx); err != nil {
		log.Fatal(err)
	}

	duration := time.Since(start)

	// Print results
	scanner.PrintResults()
	fmt.Printf("\n[*] Scan completed in %v\n", duration)
}

