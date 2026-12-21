# GNS3 switch port reference

Generated from the saved configuration in the two portable project files. Each table lists the GNS3 port index, port type, VLAN and connected endpoint. Use the switch Configure window to check the settings after import.

## Standalone five-switch topology

Project: [Five-Switch-Topology.gns3project](Five-Switch-Topology.gns3project)

### s1

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h1 (port 0) |
| 2 | access | 1 | h2 (port 0) |
| 3 | access | 1 | mgmt (port 0) |
| 4 | access | 1 | s2 (port 4) |
| 5 | access | 90 | s3 (port 5) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |

### s2

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h3 (port 0) |
| 2 | access | 1 | h4 (port 0) |
| 3 | access | 1 | decoy1 (port 0) |
| 4 | access | 1 | s1 (port 4) |
| 5 | access | 1 | s3 (port 4) |
| 6 | access | 1 | s4 (port 4) |
| 7 | access | 1 | Unconnected |

### s3

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h5 (port 0) |
| 2 | access | 1 | h6 (port 0) |
| 3 | access | 1 | atk1 (port 0) |
| 4 | access | 1 | s2 (port 5) |
| 5 | access | 90 | s1 (port 5) |
| 6 | access | 91 | s5 (port 5) |
| 7 | access | 1 | Unconnected |

### s4

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h7 (port 0) |
| 2 | access | 1 | h8 (port 0) |
| 3 | access | 1 | h9 (port 0) |
| 4 | access | 1 | s2 (port 6) |
| 5 | access | 1 | s5 (port 4) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |

### s5

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h10 (port 0) |
| 2 | access | 1 | h11 (port 0) |
| 3 | access | 1 | h12 (port 0) |
| 4 | access | 1 | s4 (port 5) |
| 5 | access | 91 | s3 (port 6) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |

## VMware connectivity layout

Project: [VMware-Connectivity.gns3project](VMware-Connectivity.gns3project)

### s1

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | Windows Client (port 0) |
| 2 | access | 1 | h2 (port 0) |
| 3 | access | 1 | mgmt (port 0) |
| 4 | access | 1 | s2 (port 4) |
| 5 | access | 90 | s3 (port 5) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |

### s2

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | Ubuntu Server (port 0) |
| 2 | access | 1 | h4 (port 0) |
| 3 | access | 1 | decoy1 (port 0) |
| 4 | access | 1 | s1 (port 4) |
| 5 | access | 1 | s3 (port 4) |
| 6 | access | 1 | s4 (port 4) |
| 7 | access | 1 | Unconnected |

### s3

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h5 (port 0) |
| 2 | access | 1 | h6 (port 0) |
| 3 | access | 1 | Kali Test VM (port 0) |
| 4 | access | 1 | s2 (port 5) |
| 5 | access | 90 | s1 (port 5) |
| 6 | access | 91 | s5 (port 5) |
| 7 | access | 1 | Unconnected |

### s4

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h7 (port 0) |
| 2 | access | 1 | h8 (port 0) |
| 3 | access | 1 | h9 (port 0) |
| 4 | access | 1 | s2 (port 6) |
| 5 | access | 1 | s5 (port 4) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |

### s5

| Port | Type | VLAN | Connected endpoint |
| --- | --- | --- | --- |
| 0 | access | 1 | Unconnected |
| 1 | access | 1 | h10 (port 0) |
| 2 | access | 1 | h11 (port 0) |
| 3 | access | 1 | h12 (port 0) |
| 4 | access | 1 | s4 (port 5) |
| 5 | access | 91 | s3 (port 6) |
| 6 | access | 1 | Unconnected |
| 7 | access | 1 | Unconnected |
