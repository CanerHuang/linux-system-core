# linux-system-core

systemCore：以 gRPC 對外、在 Debian / Ubuntu 上管理網路、防火牆、系統服務與系統資訊的 daemon。
設定檔是 `conf/systemcore.toml`（部署時的參數）與 `systemcore-setting.toml`（可由 gRPC 改的設定）。

## 需要配合的 Linux 套件

目標平台：Debian 12、Ubuntu 22.04 / 24.04。systemCore 本身是靜態連結的單一執行檔，
不需要額外的函式庫；下面是它在**目標機器上**會呼叫、或會接管設定檔的套件。
路徑都在 `conf/systemcore.toml` 的 `[paths]`、`[firewall]`、`[service.*]` 裡宣告，
換路徑改那裡，不改程式。

| 套件 | systemCore 用到什麼 | 用在哪裡 | 沒有會怎樣 |
|---|---|---|---|
| `systemd` | `/bin/systemctl`；daemon 自己也以 systemd unit 執行（`systemd/systemcore.service`） | 服務管理、網路接管（停用 / mask 其他網路管理程式）、重開機 / 關機 | 必要，起不來 |
| `iptables` | `/usr/sbin/iptables`、`iptables-restore`；管 IPv6 時另加 `ip6tables`、`ip6tables-restore` | `[firewall]` | 防火牆功能啟動失敗。`ip6tables` 路徑留空則不需要 v6 工具 |
| `tzdata` | `/usr/share/zoneinfo` | 時區設定（`SystemTimezoneSet`） | 載入期檢查 `zoneinfo_dir`，沒有就起不來 |
| `openssh-server` | `ssh.service` | `[service.ssh]`，只做啟停 | 該服務回「沒有安裝」，其他功能不受影響 |
| `snmpd` | `snmpd.service`、`/etc/snmp/snmpd.conf`（整檔覆寫） | `[service.snmp]` | 同上 |
| `systemd-timesyncd` | `systemd-timesyncd.service`、`/etc/systemd/timesyncd.conf`（整檔覆寫） | `[service.ntp]`，設備自己對時，不對 LAN 提供校時；沒填伺服器就不對時，FallbackNTP 固定指向 127.0.0.1 | 同上。見下方備註 |

一次裝齊（以 Debian 12 為例，Ubuntu 相同）：

```sh
apt install systemd iptables tzdata openssh-server snmpd systemd-timesyncd
```

備註：

- **`systemd-timesyncd`**：Ubuntu 預裝；Debian 12 標準安裝有，精簡安裝（例如實驗室的 Proxmox VM）可能沒有，要自己裝。它跟 `chrony`、`ntpsec`、`ntp` 在套件層互斥（都提供 `time-daemon`），裝它會移除已裝的另一套。unit 有 `ConditionVirtualization=!container`，在 LXC / Docker 容器裡不會跑，時間由宿主機負責。
- **`iptables` 要 nf_tables 後端**：Debian 12 與 Ubuntu 22.04 / 24.04 的 `iptables` 套件預設就是（`iptables -V` 顯示 `nf_tables`）。核心模組由 iptables 自己載入，不用另外處理。
- **VLAN 與 bridge**：由 netlink 建立，不需要 `vlan`、`bridge-utils` 套件；`8021q` 與 `bridge` 核心模組由核心在建立第一個裝置時自動載入。bridge 用核心預設值，沒有開 STP：把接到同一台交換器的兩個 port 橋在一起會形成迴圈。
  - 刪除比建立慢很多，這是核心的行為：每移除一個網路裝置，核心要等一輪 RCU，每個 vlan 或 bridge 約 25–35 毫秒（核心 5.15 約 25、6.1 約 35），和裝置是不是 up、有沒有位址無關；建立 300 個只要十幾毫秒。
  - 一次拿掉很多個的變更（匯入、重置、刪除）要等這麼久：16 個約 0.5 秒，100 個約 3 秒，1000 個約 35 秒。這段時間別的變更回 Aborted。
- **bridge 的 MAC**：每個 bridge 的 MAC 都在 setting 的 `mac`，沒指定時是 systemCore 產生的隨機值（本地管理、單播），每台不同，重開機不變。建立 bridge 時就帶上，所以 udev 的 `MACAddressPolicy=persistent`（依 machine-id 與名稱產生，同一個映像檔裝出來的機器會一樣）不會改它；主機上原本就有、被接管的 bridge 也換成這一組。寫法與規則見 `conf/systemcore.toml` 的 `[default_setting]` 說明；`systemcorectl network -o wide` 的 MAC 欄是核心上的實際值。
  - 改 MAC（`NetworkInterfaceSet` 帶 `mac`）直接設在裝置上，不刪掉重建，port 與位址不動。MAC 一改，核心會清掉這個介面的鄰居紀錄、重新問 ARP，同網段的機器收到就更新（實測 0.1–2 秒，ping、TCP、SSH、gRPC 兩個方向都沒有中斷）；systemCore 不另外送 gratuitous ARP。
  - 改 MAC 之後，bridge 的 IPv6 link-local 位址維持原本那一個，不跟著變。
  - 匯入與 `ConfigResetToDefault` 不採用內容裡的 `mac`：這一台已經有同名的 bridge 就沿用它的，沒有才產生。
  - `state_dir/nics.toml` 記下這台實體網卡的永久位址。整顆硬碟或 VM 複製到另一台時，第一次啟動發現紀錄裡的網卡一張都不在，就把所有 bridge 的 `mac` 重新產生（指定過的也一樣，分不出來）並記一行 WARN。只少了幾張網卡不算；一張有永久位址的實體網卡都沒有時不判斷。
- **接管對象**：systemCore 開始設定網卡前，依 `conf/systemcore.toml` 的 `[network.takeover.*]` 讓其他會動網卡的程式停手（disable 或 mask，正在跑的可以順便停掉）；樣板形式的 unit（例如 `ifup@.service`）對每張受管的網卡各套用一次。出廠清單涵蓋目標發行版常見的幾個：Debian 12 的 `networking.service`（ifupdown）與 `ifup@.service`（ifupdown 的 hotplug），Ubuntu 22.04 / 24.04 的 `systemd-networkd.service`（netplan 的後端），以及桌面版常見的 `NetworkManager.service`（舊版發行版叫 `network-manager.service`）。機器上還有別的（例如 `dhcpcd.service`、`connman.service`）就自己加一項；整段不寫 = 什麼都不接管，啟動時記一行 WARN。
- **主備路由**：同一個目的地的多條路由用 `metric` 排先後，只決定優先順序。主線的介面被停用時會改走備援；主線只是拔線時，要 `[network.kernel]` 的 `ignore_routes_with_linkdown = 1` 才會改走備援；上游不通時核心仍然往主線送，systemCore 不做線路偵測。
- **核心的網路參數（`/proc/sys/net`）**：分兩類。唯讀檔 `[network.kernel]` 的四項（`ipv6_forwarding`、`rp_filter`、`ignore_routes_with_linkdown`、`keep_addr_on_down`）改變的是整台設備的功能，一台一個值，由出廠的人決定；setting 介面條目上的三項（`ip_forward`、`accept_ra`、`disable_ipv6`）是每張介面各自的，使用者可以經 gRPC 的 `NetworkInterfaceKernelSet` 改。值就是核心的數字。
  - 每一項都是不寫就不碰，維持發行版與映像檔給的值（例如 `rp_filter` 在 Ubuntu 是 2、在 Debian 是 0）。把某一項拿掉不會把值改回去，重開機才回到系統的值。出廠的兩個檔都不寫，升級後行為不變。
  - `ipv6_forwarding` 只寫 `all`（IPv6 轉送核心只有整機一個開關）；其餘三項寫到 `all`、`default` 與機器上每一個裝置，包含別的程式的（`docker0`、veth 等），之後新建的裝置從 `default` 繼承。寫入時機是啟動時、每次改設定時，以及介面重新出現時；`ipv6_forwarding = 1` 例外：setting 的防火牆開著、而 IPv6 的過濾不在位時不寫，原值是什麼就維持什麼（已經是 1 的不會關掉），等在位再寫，其餘照上面的時機；寫 0 一律最先寫。防火牆關閉，或 IPv6 不由防火牆管（`ip6tables` 的路徑沒寫或不能用）時照設定寫。不持續監看，別的程式事後改掉的要等下一次寫入。
  - IPv4 轉送看的是封包進來的那張介面，要讓 LAN 與 WAN 互通，兩張的 `ip_forward` 都要開。要開的轉送在防火牆步驟之後才寫，防火牆啟用而 IPv4 的過濾不在位（見「防火牆套用失敗時」）時先不開（記 ERROR），等在位才開；防火牆啟用時 FORWARD 的政策是 DROP，只開轉送不會讓封包通過，還要有放行規則。
  - docker 啟動時會把整機的 IPv4 轉送打開（`net.ipv4.ip_forward = 1` 會把每張介面的 `forwarding` 都設成 1），介面上寫的 `ip_forward = 0` 會被蓋掉，直到下一次收斂（改設定、介面重新出現或 daemon 重啟）。
- **網卡的速度（autoneg、speed、duplex）**：setting 的實體網卡可以設自動協商、自動協商但只公告一種速率與雙工（1000 Mb/s 的銅線用這種），或強制速率與雙工；gRPC 用 `NetworkInterfaceLinkSet`。寫法與規則見 `conf/systemcore.toml` 的 `[default_setting]` 說明。讀與設都用 ethtool 的 ioctl，不需要 `ethtool` 指令。
  - 每次收斂先讀網卡目前的設定，已經符合就不動；被別人改掉的，下一次收斂設回去。網卡沒有符合的模式、驅動不支援或拒絕，變更回 FailedPrecondition 並退回。強制的速率與雙工也先對網卡回報的模式檢查，網卡沒有的不送給驅動；網卡一個模式都沒回報（virtio、tun 這類）時交給驅動決定。
  - 驅動拒絕時，網卡寫回設之前的樣子：有的驅動在拒絕之前已經改了自己的狀態（igb 先把自動協商關掉）。寫回去會讓 link 重新協商一次；寫不回去時，錯誤訊息會說網卡沒有回到原本的樣子。
  - 對 `NetworkGet` 列出但還沒納管的網卡設速度，就是開始納管：位址改由 setting 決定，預設啟用所以設成 UP，mask `ifup@<裝置>`。三個都不帶只是拿掉速度設定，不是取消納管；取消納管用 `NetworkInterfaceDelete`，link 的 UP 與 mask 不會改回去。
  - 驅動回報的和設定對不上、網卡其實已經照設定設好，有兩種情況：強制的速率，很多驅動在沒有 link 時讀不到；有的驅動把要求換成別的寫法，例如 igb 把強制 1000/full 換成自動協商、只公告 1000/full。這時以 daemon 這次執行中設完之後讀到的為準：設定沒改、網卡還是那個樣子就不動；不一樣、或 daemon 剛啟動還沒設過，就設一次。
  - 強制 1000/full 在 igb 這類網卡上實際就是自動協商只公告 1000/full，而且 daemon 每次啟動會多設一次，link 斷一下；要固定 1000 Mb/s，直接寫 `autoneg = true`、`speed = 1000`、`duplex = "full"` 那一種。
  - `NetworkGet` 帶設定值，以及驅動回報的實際速率、雙工與網卡支援的模式（`link_speed_mbps`、`link_duplex`、`link_modes`）。虛擬機的網卡（virtio）多半讀不到速率，是 0。
  - ⚠ 改管理介面的速度會讓 link 重新協商，連線會斷一下；強制的速度和對面的交換器不合時 link 起不來，就連不回來，沒有自動退回。
  - ⚠ 從設定拿掉、`systemcore -release`、移除 systemCore，都不會把網卡改回自動協商，網卡維持最後的設定。
- **防火牆的轉送與位址轉換**：防火牆啟用時 FORWARD 的政策是 DROP。要讓這台機器轉送流量（當閘道、跑 tunnel），在 setting 加規則：`[firewall.forward.<名稱>]` 放行轉送（只寫發起連線的方向，回程與相關的 ICMP 錯誤自動放行；只有放行，沒有拒絕）、`[firewall.dnat.<名稱>]` 埠轉送（只對打到這台機器自己位址的連線生效，被轉送的連線自動放行）、`[firewall.snat.<名稱>]` 出口位址轉換（不寫 `to` 就用出口介面當下的位址）。三種都可以經 gRPC 新增、修改、刪除；唯讀檔的 `[firewall.forward]` / `[firewall.dnat]` / `[firewall.snat]` 放數量上限、control，以及可以用的介面或對外埠。
  - 規則只決定准不准過、位址怎麼換；封包要被轉送，進來的介面還要 `ip_forward = 1`（見上一條）。
  - systemCore 的鏈（filter 表的 `SYSTEMCORE`、`SYSTEMCORE-FORWARD`，nat 表的 `SYSTEMCORE-DNAT`、`SYSTEMCORE-SNAT`）的跳躍都接在既有規則後面，docker 自己的鏈與規則不動，照樣先生效。docker 會載入 br_netfilter，讓 bridge 內部的封包也經過 FORWARD；systemCore 對 setting 裡每個 bridge 自動放行它的內部流量。
  - 沒有啟用的 dnat / snat 規則時不碰 nat 表。總開關關掉時三種規則一起拿掉，位址轉換也停。
  - 這一版不做：拒絕規則與規則順序、從內網用外部位址連回內部主機（hairpin）、連線數或速率限制、記錄封包、tcp / udp / sctp / icmp 以外的協定、sctp 的埠轉送。
- **防火牆套用失敗時**：
  - 開機時（還有變更失敗後退回舊設定、網路變更帶動的更新時），有規則裝不上就略過那幾條，其餘照裝，INPUT 與 FORWARD 的政策照樣是 DROP：被略過的規則等於那個埠沒開（或那條轉送、位址轉換沒生效），不會全開。略過以一筆設定為單位（一個 `[firewall.input.<名稱>]`、一筆 forward、dnat、snat），IPv4 與 IPv6 分開算。log 有 ERROR 指出是哪幾條與原因，`systemcorectl firewall` 列出沒裝上的規則，收斂狀態是失敗。
  - 經 API 的變更（防火牆的各個 RPC、匯入、重置）只擋**這次變更新造成的失敗**：變更之前就已經被略過、內容沒有變的規則（同一個種類、名稱、位址家族，產生的 iptables 內容相同）照樣略過，其餘照裝，變更成功；被拒絕的規則裡只要有一條是新加的、這次改過的，或原本裝得上的，就整個拒絕並退回舊設定，訊息指出是哪幾條（種類、名稱、位址家族）與原因。所以開機時被略過的規則可以一條一條停用、刪除或改別的規則，匯出再匯入同一份設定也會成功；新加一條裝不上的規則、或把被略過的規則改成另一個仍然裝不上的內容，會被拒絕。變更成功但還有規則沒裝上時，RPC 回 OK，狀態是部分規則沒裝、清單照列，log 記一行；單一項目的變更不動收斂狀態，匯入、重置成功但還有規則沒裝上時收斂狀態是失敗。防火牆關閉時沒有「已經被略過」的規則，重新打開時裝不上的規則會讓打開失敗。
  - 基本的東西（基本規則、鏈、政策）裝不上時不改政策，維持原狀，`systemcorectl firewall` 照主機上的實際結果顯示：原本的過濾（DROP 政策與鏈）還在就顯示在位、並帶最後一次的錯誤訊息（最後一次套用沒有做完，沒做到的鏈維持原本的內容）；確實沒有過濾（政策不是 DROP 或鏈沒接上）才顯示沒有保護；問不到主機、daemon 之前也沒有判斷過時顯示不能確認，轉送不開。iptables-restore 連最基本的規則都裝不上時也是這樣處理：不換正在用的鏈，不指名個別規則。這通常是 iptables 本身或核心有問題。啟動前與 `systemcore -check` 會檢查 `iptables` 與 `iptables-restore` 能不能執行，不能就拒絕啟動；`ip6tables` 或 `ip6tables-restore` 不能執行時，IPv6 不納管並記 WARN。
  - 「在位」指政策是 DROP、鏈也建好，有規則被略過仍然算在位；轉送（IPv4 的 `ip_forward` 與 `ipv6_forwarding = 1`）在防火牆開著時要等在位才開。
  - 開機時介面步驟失敗（例如一個 vlan / bridge 建不起來）不會中止後面的步驟：其他介面、路由、防火牆、DNS、主機名稱、時區與服務都照做，收斂狀態是失敗。匯入與重置維持中止並退回舊設定。
- **sctp**：input 與 forward 規則的 `protocol` 可以寫 `sctp`，用法跟 tcp / udp 一樣（`port` 或 `ports`、`interfaces`、`sources`）。例如 5G 核心網路的基地台連 AMF 的 N2：唯讀檔 `[firewall.input.ngap]` 寫 `protocol = "sctp"`、`port = 38412`，setting 再用 `interfaces` 與 `sources` 限制在 N2 的介面與基地台的網段。
  - 核心需要 `xt_sctp` 模組，iptables 會自己載入；Debian 12 與 Ubuntu 22.04 / 24.04 的核心都有，連線追蹤的 sctp 支援內建在 nf_conntrack。核心沒有這個模組時這條規則裝不上：開機時略過它（見「防火牆套用失敗時」），經 API 新加一條會被拒絕，訊息會指出需要 `xt_sctp`。
  - 對端有多個位址（SCTP multi-homing）時，把它的每一個位址都寫進 `sources`。只寫主要位址時平常也連得上，另一條路徑也會被確認可用；但主要路徑斷掉、改走另一個位址的那一刻，從那個位址來的前幾個封包會被擋掉，中斷會比較久，剩下的這條路徑也可能被對方判定成不穩定。
  - dnat 不支援 sctp：SCTP 把位址寫在封包內容裡，位址轉換改不到，對端有多個位址時會壞。snat 不分協定，規則的寫法不變。
- **本機開放埠依介面限制與埠範圍**：`[firewall.input.<名稱>]` 的 `interfaces` 是這個埠最多能開在哪些介面，setting 的 `interfaces` 是實際開在哪（空 = 允許的全部）；被 input 規則寫到的介面不能刪。唯讀檔也可以用 `ports` 給一個範圍取代固定的 `port`，實際的埠由 setting 的 `port`（與選填的 `port_end`）在範圍內選。
- **不需要的東西**：網路設定直接走 netlink，不用 `iproute2` 的 `ip` 指令，也不需要 `dhclient`。NetworkManager、`networking.service`（ifupdown）、`systemd-networkd` 不是依賴；它們若存在，systemCore 接管網路時會停用或 mask，還給系統時復原。
- **介面與裝置名稱不能用 `all`、`default`**：它們是核心 `/proc/sys/net/ipv*/conf/` 底下的目錄名，核心不接受同名的裝置。填介面名稱的地方（網卡的替代名稱與 `device`、vlan / bridge 的名稱、規則引用的介面、唯讀檔的介面清單）都擋，載入設定、`-check`、gRPC 都回錯；`all*`、`default*` 這種前綴不受影響。
- **unit 名稱要寫正式名稱**：`[service.*].unit` 不接受別名（例如 Debian 12 上 `ntp.service` 是 `ntpsec.service` 的別名、`sshd.service` 是 `ssh.service` 的別名）。別名的連結只在 unit enabled 時存在，disable 後就找不到。

## 命令列工具 systemcorectl

`systemcorectl` 跟 daemon 一起由 `build.sh` 編好放在 stage 目錄。預設連本機的 UDS
`/run/systemcore/systemcore.sock`（出廠 `[server.grpc].unix_socket` 的值，只有 root 連得上）；
`--addr host:port` 改連 TCP，`--tls`、`--cacert`、`--cert`、`--key` 對應 TLS 與 mTLS。

```
systemcorectl status                 # 一次看全部
systemcorectl network -o wide        # 介面的所有欄位
systemcorectl monitor                # CPU、記憶體、磁碟、開機時間與介面的流量
systemcorectl service restart ssh
systemcorectl config export -o backup.toml
systemcorectl config import backup.toml   # 先驗證，再要求確認；腳本裡加 --yes
systemcorectl --json route           # 原始的 API 回應
```

`systemcorectl status` 第一行是收斂的健康狀態（health 的 `systemcore.converge`），`--json status` 輸出 `{"converge": …, "state": …}`。

`/run/systemcore` 由 unit 檔的 `RuntimeDirectory` 在啟動前建立；不經 systemd 手動執行 daemon
時，要先 `mkdir -p /run/systemcore`，否則 daemon 會因為 socket 的目錄不存在而啟動失敗。

## gRPC 的維運

- **health**：兩個 listener 都有標準的 gRPC health 服務，狀態一致。整體（服務名 `""`）在 API 起來後就是 SERVING，表示可以連上來修；`systemcore.converge` 是機器是否在設定上：開機收斂每一步都成功為 SERVING，任何一步失敗為 NOT_SERVING，之後整份重新收斂（ConfigImport、ConfigResetToDefault）成功改回 SERVING（還有防火牆規則沒裝上時是 NOT_SERVING，見「防火牆套用失敗時」），單一項目的 Set 不改它，變更失敗而退回舊設定也失敗時設成 NOT_SERVING。監控要看機器有沒有照設定跑就查 `systemcore.converge`；負載平衡或存活檢查用整體的，收斂失敗不會把唯一能修它的 API 擋掉。daemon 開始關閉時兩個都變 NOT_SERVING。
- **reflection**：`[server.grpc].reflection = true` 開啟 server reflection，grpcurl 不帶 proto 就能列出與呼叫整個 API。出廠關閉；它揭露整個 API 介面，TCP 是 plaintext 時不要開。
- **憑證輪替不用重啟**：每次 TLS 握手前檢查 cert、key、client_ca 有沒有換（stat，跟著符號連結走，ACME 換連結也算），有就重讀。cert 與 key 換到一半讀不進來時沿用舊的並記一行 ERROR，兩個都換好後的第一個握手就用新的；mtls 換了 client_ca，舊 CA 簽的用戶端憑證從下一個握手起被拒。
- **設定內容的大小上限**：兩份設定檔、ConfigValidate 與 ConfigImport 的內容，大小不超過 1 MiB（1,048,576 bytes），表格標題、key 與陣列元素合計不超過 20,000 個（怎麼數見 `conf/systemcore.toml` 開頭），巢狀不超過 32 層。超過的在解析之前、也在排隊之前就拒絕，回 InvalidArgument。大小的訊息帶實際的大小，例如 `1300000 bytes, more than the 1048576 allowed`；另外兩個帶行號，例如 `line 812: more than 20000 keys, tables and array values`。gRPC 訊息本身的上限仍是 4 MiB，1–4 MiB 的內容收得到，但會被這個上限拒絕。
  - 經 gRPC 的單項變更（例如一直加路由、位址或很長的 search 網域）讓 setting 寫出來會超過上限的，同樣回 InvalidArgument，而且不套用；所以 daemon 寫出去的 setting 檔一定讀得回來，匯出的內容也一定匯得回去。
  - ConfigValidate 與 ConfigImport 的內容一次只解析一份，後到的排隊；排隊時用戶端取消或逾時就不做。解析之後的套用照舊：別的變更進行中回 Aborted。
  - 有 setting 檔、啟動時補寫（服務或 bridge 的 mac）之後才超過上限時，daemon 照常啟動、用補完的設定，但寫不回 setting 檔。這時記憶體裡的設定已經超過上限，之後每一個單項變更都會因為寫出來還是超過而被拒，連改主機名稱、刪掉一個 bridge 也一樣。
    - 看得出來的地方：啟動時那一行 ERR（`what was filled in could not be written to the setting file`）、`-check` 的 note（`the start uses what it fills in, but cannot write it to the setting file`）、變更被拒的訊息（`the setting would be too large to write`）。
    - 解法：用 ConfigImport 匯入一份較小的設定，或停掉 daemon 手改 setting 檔。
  - 解析的時間：認得的內容在上限以內都不到 0.5 秒。不認得的 key 或表格很多時，時間和「不認得的數量 × 內容大小」成正比；上限以內最壞的寫法（20,000 個不認得的 key、內容接近 1 MiB）在開發機約 9 秒。一次只解析一份，但一份用的 CPU 不只一個核心：2 vCPU 的實驗機上，這樣一份要 9 秒、用掉 11.6 秒的 CPU，排隊解析的期間 daemon 的 CPU 是 120–141%。
- **改 vlan／bridge 時維持 MTU 的設定**：`NetworkInterface` 的 `mtu` 是核心回報的實際值，`mtu_setting` 是 setting 裡的值（0 = 沒寫，systemCore 不碰這張介面的 MTU）。`NetworkInterfaceSet` 是整筆取代，要改 vlan／bridge 的其他欄位（例如 `ports`、`mac`）而不動 MTU，就把 `mtu_setting` 原樣帶進 `mtu`：沒設的帶 0 還是不設定，設了 9000 的帶回去還是 9000。帶實際值 `mtu` 的話，原本沒設的會多出一個設定，之後每次收斂都套用。設過的 MTU 沒辦法經 API 改回不碰。
- **首筆監控**：啟動後約 0.2 秒就有第一筆資源快照，MonitorResource 不必等一整個 `cpu_sample_interval`。
- **網路介面的流量**：MonitorResource／MonitorResourceStream 的 `interfaces`，先是 NetworkGet 列出的介面，名稱與順序相同；接著是唯讀檔 `[monitor] extra_interfaces` 列的、主機上有的裝置（`monitor_only = true`，照裝置名稱排序），例如被 `[network.discover] hide` 擋掉的 tun，它們只回報流量，不在 NetworkGet 裡，也不能經 gRPC 設定。
  - 每筆另有 `carrier`、`device_kind`，和 NetworkGet 同一個意思；`speed_mbps` 是實體網卡的連線速率（Mb/s），只對有 link 的實體網卡讀（ethtool），tun、bridge、vlan、沒有 link、驅動沒有回報的都是 0。
  - 累計數字是核心的（和 `/proc/net/dev`、`ip -s link` 相同），從開機或裝置建立以來；vlan、bridge 被刪掉重建就從 0 開始。裝置不在時那一列照樣有，數字都是 0。
  - 速率是相鄰兩次取樣之間的平均，每秒，取樣間隔就是 `[monitor] cpu_sample_interval`。介面第一次出現、裝置重建的那一輪，以及累計數字比上次小的那一個，速率是 0。
  - 單位是 bytes 與封包，要顯示 bit/s 就乘 8。沒有連線速率、歷史紀錄與告警：趨勢圖由前端自己累積 stream 的資料。
  - bridge 與它的 port、vlan 與它的 parent 會算到同一個封包，數字不互相扣除，不要把所有介面加總。
  - 每次取樣做一次 netlink 的介面列表（和 NetworkGet 一樣），不拿設定的鎖，變更進行中也照常取樣。

## 開機順序

systemCore 的 unit 是 `Type=notify`，daemon 在**服務以外的步驟都做完**（核心參數、介面、路由、防火牆、轉送、DNS、主機名稱、時區）、開始啟動服務之前，通知 systemd 就緒。unit 排在 `network.target` 與 `network-online.target` 之前，所以排在這兩個 target 後面的服務，要等 systemCore 就緒才啟動，那時看到的位址、路由、防火牆政策、`resolv.conf` 與主機名稱都已經是設定的樣子。

- **產品的服務要等網路設好**：在自己的 unit 寫

  ```ini
  [Unit]
  Wants=network-online.target
  After=network-online.target
  ```

  排在 `network.target` 後面的服務（sshd 等多數服務）同樣會等 systemCore 就緒。
- **步驟失敗也照樣就緒**：失敗由收斂狀態回報（`systemctl status` 與 `systemcorectl status` 的 `converged no`），不會把後面的服務一起拖住。啟動前就拒絕啟動（例如 `iptables` 不能執行、接管失敗）時程式結束，systemd 記為啟動失敗，排在後面的服務照樣啟動。
- **就緒最晚在啟動後 60 秒**：到了還沒做完也照樣通知就緒並記 WARN，`systemctl status` 寫出卡在哪一步；unit 的 `TimeoutStartSec` 是 90 秒。正常情況這些步驟幾秒內做完。
- **看進度**：`systemctl status systemcore` 的 `Status:` 一行寫出做到哪一步，做完顯示成功或哪幾步失敗；`systemctl is-active systemcore` 在就緒前是 `activating`，就緒後是 `active`。gRPC 等整個收斂（含服務）做完才開始服務。
- **systemCore 管的服務在就緒之後啟動**：它跟著 systemd 排定的啟動工作一起等（`systemctl start` 沒有用 `--no-block`）：不等待的話，還排在佇列裡的 unit 狀態是 inactive，和「沒啟動」分不出來。就緒不等服務步驟，所以和排在 `network-online.target` 後面的服務不會互相等。

## 安裝

發行包由 `./build.sh --tar` 產生，檔名是 `systemcore_<版本>_<架構>.tar.gz`；解開後是 `systemcore/` 目錄，裡面除了 binary、`conf/systemcore.toml.example`、`template/` 與 `systemcore.service`，還有 `install.sh`、`update.sh`、`uninstall.sh`、`lib/common.sh` 與 log 的輪替設定 `systemcore.logrotate`。三支腳本都在發行包的目錄裡以 root 執行，`-h` 印出用法。

```sh
./install.sh --config <這台的唯讀檔> [--setting <setting 檔>] [--prefix /opt/systemcore] [--no-start] [--allow-disconnect] [--yes]
```

- **裝到哪裡**（`--prefix` 預設 `/opt/systemcore`）：
  - `<prefix>/running/daemon/systemcore/`：`systemcore`、`systemcorectl`、`conf/systemcore.toml`（這台的唯讀檔）、`conf/systemcore.toml.example`、`template/`
  - `<prefix>/running/config/systemcore-setting.toml`：不給 `--setting` 時，第一次啟動用唯讀檔的 `[default_setting]` 寫出來
  - `<prefix>/running/log/systemcore.log`：daemon 的輸出（unit 的 `StandardOutput=append:`，不在 journal 裡）
  - `/etc/systemd/system/systemcore.service`：路徑換成 `--prefix`，enable
  - `/usr/local/bin/systemcorectl`：連到上面的 `systemcorectl`
  - `/etc/logrotate.d/systemcore`：主機有 logrotate 才裝（每週，或滿 50 MB 時輪替，留 8 份，`copytruncate`）；沒有的話 log 不輪替，裝了 logrotate 後跑一次 `update.sh` 會補上
  - `[paths] state_dir`（預設 `/var/lib/systemcore`）：daemon 第一次接管時建立，放接管紀錄 `takeover.toml`
- **`resolv.conf` 的接管與接管紀錄**：`[paths] resolv_conf` 是連結時，systemCore 每次要寫它之前都先接管：把連結指到哪裡記進接管紀錄，停用 systemd-resolved，再換成一般檔案。開機、經 gRPC 改 DNS、匯入、重置、退回舊設定都一樣；daemon 跑著時被換回連結（例如套件升級），下一次寫之前也照樣接管並記錄。
  - 接管紀錄寫不進去時（紀錄內容壞掉或巢狀太深、`state_dir` 不能寫），就不接管：連結與 systemd-resolved 都不動，也不寫 `resolv.conf`。
  - 開機時 DNS 步驟失敗，收斂狀態是 NOT_SERVING；經 gRPC 改 DNS 回 FailedPrecondition，設定退回。log 的 ERR 寫明紀錄檔的路徑。
  - 把紀錄檔修好或移開之後，下一次收斂或 DNS 變更就照正常接管並記下來。`resolv.conf` 本來就是一般檔案時不記錄。
- **唯讀檔**：不給 `--config` 就用發行包的範例，它的網卡是 `eth0`、`[default_setting]` 的位址也不會是這台的，所以實際安裝都要給這台自己的唯讀檔。
- **流程**：
  1. 檢查主機：root、systemd、架構相符、還沒有安裝、唯讀檔指的 `iptables` 存在。缺的套件只說明要裝什麼，腳本不自己安裝。
  2. 複製程式、放設定檔。
  3. 用 `systemcore -check` 檢查這份安裝，並印出 systemCore 會做什麼：接管哪些 unit、管哪些介面、介面上的位址與路由。
  4. 防斷線檢查（見下一點），然後確認。
  5. 安裝並 enable unit、啟動。
  6. 最多等 75 秒確認健康：unit 是 active（daemon 通知 systemd 就緒之後才是，見「開機順序」），而且連續幾秒都是同一個 pid（啟動失敗時 systemd 會每 10 秒重啟一次，腳本看到一直重啟就提早判定失敗）；唯讀檔有 `unix_socket` 時，再用 systemcorectl 確認有回應。收斂狀態是 NOT_SERVING 時只警告並印出 log 裡的 ERR，不算失敗。
  中途停下的安裝可以再跑一次；已經裝好的（unit 檔在）不動，請改用 `update.sh`。`--no-start` 只安裝不啟動，下次開機才啟動。
- **防斷線檢查**：啟動後，受管介面上不在 setting 裡的位址與路由都會被移除。從 SSH 執行時，腳本把 `SSH_CONNECTION` 交給 `systemcore -check -ssh-connection`，由程式判斷兩件事：連線用的本機位址會不會被移除，以及啟動後還有沒有路由回到連進來的位址。位址會被移除、或沒有路由回去時，腳本停下並說明，加 `--allow-disconnect` 才繼續。判斷不出來時（沒有 `SSH_CONNECTION`，例如從主控台執行，或經 `sudo` 執行而環境變數被清掉）不擋下，但會警告，並在確認的提示裡標出來。
- **`systemcore -check`** 可以單獨用：`systemcore -check --config <唯讀檔> --setting <setting 檔> [-ssh-connection "$SSH_CONNECTION"]`，要在 `running/daemon/systemcore/` 底下執行，`template/` 的相對路徑才找得到。它不寫任何檔、不動主機；結束碼 0 表示 daemon 可以用這兩份檔啟動，1 表示有問題，一行一個問題。檢查的範圍是兩份檔的驗證，加上這台主機上會讓啟動直接失敗的條件：`iptables` 不能執行、有替代名稱的網卡不存在、TLS 憑證與金鑰載入不了、`state_dir` 不能寫。沒有問題時印出固定格式的摘要，格式見 `cmd/systemcore/check.go`，給腳本讀。

## 升級

```sh
./update.sh [--prefix /opt/systemcore] [--backup <目錄>] [--yes]
./update.sh --rollback [--yes]
```

- **換掉的**：`systemcore`、`systemcorectl`、`template/`、`conf/systemcore.toml.example`、unit 檔。**不動的**：部署的 `conf/systemcore.toml`、setting 與 log。
- **流程**：
  1. 顯示「目前版本 -> 新版本」；新版本比較舊，或是同一版時，要確認。
  2. 把執行中的版本放進 `<prefix>/.prev.new/`：程式、`template/`、unit，以及唯讀檔與 setting 的副本。`--backup` 另外把唯讀檔與 setting 打包到指定目錄；沒有給時，副本只跟著保留的那一版，升級成功後在 `.prev/`，升級失敗就跟 `.prev.new/` 一起丟掉（部署的兩份檔本身照舊）。上一次升級中斷時留下的 `.prev.new/` 會先清掉。
  3. 複製新版，用新版的 `-check` 檢查現有的兩份檔。不通過就從 `.prev.new/` 搬回來，舊版從頭到尾沒有停過，並列出要改什麼。唯讀檔的格式在新版改了時，腳本不自動改寫，只擋下來，每一版的格式變動見下面的「升級注意」。
  4. 換 unit、重啟。重啟時管理連線會短暫中斷，daemon 也會重跑啟動收斂：已經符合設定的位址與路由不會被動到；防火牆的鏈會在一次交易裡整組重建，中間沒有空窗，但規則的計數器會歸零。
  5. 最多等 75 秒確認健康（判斷方式同安裝），成功就印出新版啟動以來的 WARN / ERR 與收斂狀態，`.prev.new/` 也在這時換成 `.prev/`，保留到下一次升級。
- **升級失敗時 `.prev/` 不變**：新版的 `-check` 不通過、或起不來而自動回到舊版時，`.prev/` 維持這次升級之前的樣子，上一次升級留下的那一版照樣可以 `--rollback` 回去。
- **升級後起不來**：自動回到舊版，也就是把程式、unit，以及升級前的 setting 副本放回去，重啟舊版並確認，再印出新版失敗時的 log。舊版也起不來時，`.prev.new/` 會留著，訊息會寫出它的位置。
- **`--rollback`**：升級成功之後，想回到 `.prev/` 裡的那一版時用。先用舊版的 `-check` 檢查現在的兩份檔；不接受時，改用升級前的副本，並要先確認（升級後對設定做的修改會不見）。目前的版本會換進 `.prev/`，再跑一次 `--rollback` 就回到它。

## 移除

```sh
./uninstall.sh [--prefix /opt/systemcore] [--no-backup] [--keep-takeover] [--yes]
```

- **流程**：
  1. 確認：列出會刪什麼、留什麼、備份放哪裡、網路會怎樣。回答 n 就什麼都不做，也不留備份。
  2. 把唯讀檔、setting 與接管紀錄打包到 `/root/backup/systemcore-<日期>.tar.gz`（`--no-backup` 略過）。
  3. 停止並 disable 服務。
  4. 執行 `systemcore -release`，交還網路。
  5. 刪掉 unit、安裝目錄（`<prefix>/running` 與 `.prev`）、`/usr/local/bin/systemcorectl`、logrotate 檔、接管紀錄與網卡紀錄（`state_dir/nics.toml`）。
  6. 提示重開機。
  `-release` 沒有做完時，腳本會重新 enable 並啟動 systemcore，什麼都不刪：開機時一定要有東西在管網路。
- **`systemcore -release --config <唯讀檔>`**：照 `state_dir/takeover.toml` 交還網路，產品自己的移除腳本也可以直接用。它只還原「開機時由誰管網路」，不啟動任何網路管理程式，也不動當下的位址、路由與防火牆：
  - 紀錄裡 systemCore disable 的 unit 重新 enable；mask 的 unmask。unit 的狀態已經被別人改過的，維持現狀並說明。
  - `[network.takeover]` 裡 mask 型的 unit（含 `ifup@<網卡>.service` 的每個 instance），現在是 masked 的，沒有紀錄也照樣 unmask。mask 不影響 enable 狀態，unmask 只是讓它回到原本的狀態；輸出會註明「沒有紀錄，可能是舊版 systemCore 或管理者 mask 的」，並附上 mask 回去的指令。管理者在安裝 systemCore 之前自己 mask 的，要照那行指令再 mask 一次。
  - disable 型的 unit 沒有紀錄時，只列出現況與 enable 的指令：原本是不是 enabled 已經無從得知。
  - `resolv.conf` 原本是連結的，換回原本的連結，並 enable systemd-resolved（不啟動）。連結的目標在 `/run` 底下、而且 resolved 沒在跑時，先把現在的內容寫到目標，所以到重開機前名稱解析照舊；重開機後 `/run` 清空，由 resolved 自己產生。目標不在 `/run` 底下又不存在時不換，只印出指令。沒有紀錄時只列出手動的指令，照做的話從那時起到重開機都查不到名稱。
  - 做完刪掉紀錄；有一項失敗就保留紀錄，結束碼 1，修好後再跑一次即可。daemon 還在跑時會提醒先停掉它。
- **要重開機才算完全交還**。在重開機之前，位址、路由、防火牆規則與核心參數都維持 systemCore 最後設的值；重開機之後，網路由交還的管理程式照它自己的設定檔設定，位址是 `/etc/network/interfaces`、netplan 或 NetworkManager 裡寫的，不是 systemCore 最後設的值。重開機前請先確認那些檔案裡有這台需要的位址。
- **不還原的**：hostname、時區、受管服務的設定檔與啟停狀態、`resolv.conf` 的內容。systemCore 沒有記下它們原本的值，而且這些是主機現在正在用的設定。
- **`--keep-takeover`**：不交還網路，systemCore 停掉的網路管理程式維持停用。重開機後就沒有東西會設定網路，除非另外安排好了。網卡紀錄照樣刪掉。接管紀錄（`state_dir/takeover.toml`）會留著，結尾會列出紀錄裡還接管著的 unit，以及每一個要怎麼交還（mask 的用 `systemctl unmask`，disable 的用 `systemctl enable`）。要交還時，可以再裝一次 systemCore 後跑 `uninstall.sh` 或 `systemcore -release`，也可以照那幾行指令手動處理。紀錄一定要留著：再裝一次時 unit 已經是 masked／disabled，新的 daemon 不會再記；紀錄不見的話，disable 型的 unit 原本是不是 enabled 就無從得知。
- 交還網路的流程只在 Debian 12（ifupdown）實機驗證過。Ubuntu（netplan 的 `systemd-networkd`、`systemd-resolved`）的部分只有單元測試。

## 升級注意

- **bridge 的 MAC 會變一次**：升級後第一次啟動，setting 檔會被補上每個 bridge 的 `mac`（隨機值）並寫回，bridge 的 MAC 跟著變一次。核心會重新問 ARP，同網段的機器收到就更新，實測連線沒有中斷（見上面「bridge 的 MAC」）。要用原本的 MAC，升級後用 `NetworkInterfaceSet` 把它指定回去。`update.sh` 先跑的新版 `-check` 會列出會補 `mac` 的 bridge，不寫檔。
- **唯讀檔的 `[default_setting]` 不可以寫 `mac`**：寫了載入失敗。
- **匯入有 bridge 的設定後，setting 檔是 systemCore 重新編碼的**：註解與排版不保留，之後匯出的內容和當初匯入的不同（`mac` 是這一台的）。沒有 bridge 的匯入照舊原封不動寫進檔案。
- **退回舊版**：舊版不認得 `mac`，只要設定裡有 bridge，`update.sh --rollback` 的舊版 `-check` 就會拒絕現在的 setting，改用升級前留下的唯讀檔與 setting（要確認，升級後改過的設定會丟掉）。
- **整顆硬碟複製到另一台**：bridge 的 MAC 會在那一台第一次啟動時重新產生（見上面「bridge 的 MAC」）。setting 裡分不出某個 `mac` 是指定的還是產生的。
- **本機開放埠的來源清單意思反過來了**：`[firewall.input.*]` 的 `sources` 空清單（或不寫）原本是「這個埠關閉」，現在是「不限來源」，IPv4 與 IPv6 都放行；全檔的來源清單都是這個意思。舊 setting 裡啟用而 `sources` 是空的 input 規則，升級後會對所有來源開放，啟動時每條記一行 WARN。要關一個埠就把那條規則停用（`enabled = false`）。出廠值每一條都明寫 `0.0.0.0/0`，不受影響。
- **`FirewallRuleSet` 多了 `interfaces`**：跟 `sources` 一樣整份取代。沒帶這個欄位的舊呼叫端等於送空清單（允許的全部），會把使用者先前設的介面限制清掉。
- **同一個目的地的多條路由要寫 metric**：setting 的 `[[route]]` 多了 `metric`。同一個 destination 有兩條以上而沒寫 metric（或 metric 相同）的舊 setting 會載入失敗，要先替每一條補上不同的 metric（數字小的優先）；只有一條的不用改。這種設定在舊版裡第二條本來就裝不進核心。
- **`all`、`default` 不能當介面名稱**：setting 或唯讀檔用了這兩個名稱（例如 bridge 叫 `all`）的，新版會載入失敗，核心本來也建不出這種裝置。升級前先改名；`update.sh` 會先用新版的 `-check` 檢查，有這種設定時在換版之前就停下。
- **`firewall on` 不等於有保護**：開機時有規則裝不上，新版會略過那幾條，其餘照裝。升級後用 `systemcorectl firewall` 或 `systemcorectl status` 看實際狀態與沒裝上的規則。
- **設定內容不可超過 1 MiB，也不可超過 20,000 個表格標題、key 與陣列元素**：超過的設定檔新版不收。`update.sh` 先跑的新版 `-check` 會擋下來，不會換版；照「設定內容的大小上限」拆小或刪掉用不到的部分再升級。正常的設定是幾百個、幾十 KB，1000 個 vlan 約 6000 個、約 100 KB。
- **設定檔的巢狀上限是 32 層**：一個 key（含表格標題）超過 32 段，或陣列與 inline table 疊超過 32 層，載入設定、`-check`、gRPC 都回錯，訊息帶行號；正常的設定不到 10 層，不受影響。
- **語法與型別錯誤的用字隨 TOML 函式庫升級而變**：`line N, column M:` 的格式與一次列出所有錯誤都不變；型別錯誤多了鍵名。有比對訊息字串的程式要注意。
- **接受 TOML 1.1 的寫法**：inline table 可以換行、結尾可以有逗號，字串可以寫 `\xHH`。用了這些寫法的設定檔舊版讀不了，退回舊版前要先改回來，或讓 daemon 經 API 改一次設定，把檔案重新寫過（沒有 bridge 的匯入會照原樣寫進 setting 檔，不會重新寫）。
- **unit 的型態與順序改了**：unit 是 `Type=notify`，排在 `network.target`、`network-online.target` 之前（見「開機順序」），不再等 `network-online.target`。`update.sh` 會換掉 unit 檔；退回舊版時 unit 跟著換回。自己寫的 unit 若有 `Before=systemcore.service` 或假設它「一啟動就算好了」，要檢查順序；`systemctl start`／`restart` 現在會等到就緒才返回。
- **接管對象搬進唯讀檔**：原本寫死在程式裡的五項變成 `[network.takeover.*]`，出廠檔照舊列著，行為不變。用自己的唯讀檔時要把這一段加上，否則 systemCore 不接管任何網路管理程式（啟動時會記 WARN）。
- **接管紀錄**：這一版開始，daemon 接管網路時會把它 mask、disable 的 unit 與換掉的 `resolv.conf` 連結記在 `[paths] state_dir`（預設 `/var/lib/systemcore`，唯讀檔不用加這一行）；目錄要可以寫，寫不進去時接管會停下、daemon 不啟動，`systemcore -check` 會先檢查。前一版做的接管沒有紀錄，`systemcore -release` 對它們的處理見上面的「移除」。
- **唯讀檔的網卡表格改名**：`[network.interface.<名稱>]` 改成 `[network.physical.<名稱>]`，欄位不變（`control` 不寫時現在是 true）。舊的唯讀檔會因為不認得的鍵而載入失敗，要照新名稱改。`systemcore-setting.toml` 不用動，它的 `[network.interface.*]` 照舊。
