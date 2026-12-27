//! What each protocol is for.

use crate::Lang;

/// What a protocol is for. Accepts the root field name (`ip`) or the short name
/// (`IPv4`), in any letter case.
pub fn protocol_help(name: &str, lang: Lang) -> Option<&'static str> {
    let is = |names: &[&str]| names.iter().any(|known| known.eq_ignore_ascii_case(name));
    PROTOCOLS.iter().find(|(names, _)| is(names)).map(|(_, texts)| lang.pick(*texts))
}

/// Names, and the text in the order of [`Lang::ALL`].
static PROTOCOLS: &[(&[&str], [&str; 5])] = &[
    (
        &["eth", "Ethernet"],
        [
            "Ethernet carries data between devices of the same local network, by cable or through a Wi-Fi card that presents its traffic this way. Its MAC addresses never go beyond the first router.",
            "Ethernet transporte les données entre machines d'un même réseau local, par câble ou via une carte Wi-Fi qui présente ainsi son trafic. Ses adresses MAC ne vont jamais au-delà du premier routeur.",
            "Ethernet transporta datos entre dispositivos de una misma red local, por cable o a través de una tarjeta wifi que presenta así su tráfico. Sus direcciones MAC nunca van más allá del primer router.",
            "Ethernet überträgt Daten zwischen Geräten desselben lokalen Netzes, per Kabel oder über eine WLAN-Karte, die ihren Verkehr so darstellt. Seine MAC-Adressen gelangen nie über den ersten Router hinaus.",
            "Ethernet передаёт данные между устройствами одной локальной сети: по кабелю или через карту Wi-Fi, которая представляет свой трафик в таком виде. MAC-адреса никогда не уходят дальше первого маршрутизатора.",
        ],
    ),
    (
        &["vlan", "802.1Q", "802.1ad"],
        [
            "A VLAN tag splits one physical network into several separate virtual ones. Devices with different tags only reach each other through a router.",
            "L'étiquette VLAN découpe un réseau physique en plusieurs réseaux virtuels séparés. Des machines d'étiquettes différentes ne se joignent qu'à travers un routeur.",
            "Una etiqueta VLAN divide una red física en varias redes virtuales separadas. Los dispositivos con etiquetas distintas solo se comunican a través de un router.",
            "Ein VLAN-Tag teilt ein physisches Netz in mehrere getrennte virtuelle Netze auf. Geräte mit verschiedenen Tags erreichen sich nur über einen Router.",
            "Метка VLAN делит одну физическую сеть на несколько отдельных виртуальных. Устройства с разными метками связываются друг с другом только через маршрутизатор.",
        ],
    ),
    (
        &["arp"],
        [
            "ARP finds the MAC address of the device that holds a given IPv4 address on the local network. Without it, no IPv4 packet can be delivered over Ethernet.",
            "ARP trouve l'adresse MAC de la machine qui possède une adresse IPv4 donnée sur le réseau local. Sans lui, aucun paquet IPv4 ne peut être remis sur Ethernet.",
            "ARP encuentra la dirección MAC del dispositivo que tiene una dirección IPv4 dada en la red local. Sin él, ningún paquete IPv4 se puede entregar por Ethernet.",
            "ARP findet die MAC-Adresse des Geräts, das eine bestimmte IPv4-Adresse im lokalen Netz besitzt. Ohne ARP kann kein IPv4-Paket über Ethernet zugestellt werden.",
            "ARP находит MAC-адрес устройства, которому в локальной сети принадлежит заданный адрес IPv4. Без него ни один пакет IPv4 нельзя доставить по Ethernet.",
        ],
    ),
    (
        &["ip", "IPv4"],
        [
            "IPv4 carries packets from one machine to another across networks, router after router. It does not guarantee that they arrive.",
            "IPv4 achemine les paquets d'une machine à une autre à travers les réseaux, de routeur en routeur. Il ne garantit pas leur arrivée.",
            "IPv4 lleva los paquetes de una máquina a otra a través de las redes, de router en router. No garantiza que lleguen.",
            "IPv4 befördert Pakete von einem Rechner zum anderen über Netze hinweg, von Router zu Router. Es garantiert nicht, dass sie ankommen.",
            "IPv4 доставляет пакеты от одной машины к другой через разные сети, от маршрутизатора к маршрутизатору. Он не гарантирует, что они дойдут.",
        ],
    ),
    (
        &["ipv6"],
        [
            "IPv6 does the same job as IPv4, with addresses long enough for every device to have its own.",
            "IPv6 remplit le même rôle qu'IPv4, avec des adresses assez longues pour que chaque appareil ait la sienne.",
            "IPv6 hace el mismo trabajo que IPv4, con direcciones lo bastante largas para que cada dispositivo tenga la suya.",
            "IPv6 erfüllt dieselbe Aufgabe wie IPv4, mit Adressen, die lang genug sind, damit jedes Gerät eine eigene haben kann.",
            "IPv6 выполняет ту же работу, что и IPv4, но его адреса достаточно длинные, чтобы у каждого устройства был свой.",
        ],
    ),
    (
        &["icmp"],
        [
            "ICMP carries the control messages of IPv4: ping, unreachable destination, packet that lived too long. Blocking all of it makes failures harder to understand.",
            "ICMP transporte les messages de contrôle d'IPv4\u{a0}: ping, destination injoignable, paquet arrivé en fin de vie. Le bloquer entièrement rend les pannes plus difficiles à comprendre.",
            "ICMP transporta los mensajes de control de IPv4: ping, destino inalcanzable, paquete que ha vivido demasiado. Bloquearlo por completo hace que los fallos sean más difíciles de entender.",
            "ICMP überträgt die Kontrollnachrichten von IPv4: Ping, unerreichbares Ziel, Paket mit abgelaufener Lebensdauer. Wer es ganz blockiert, macht Störungen schwerer verständlich.",
            "ICMP передаёт служебные сообщения IPv4: ping, недоступный адресат, пакет с истёкшим временем жизни. Если полностью его заблокировать, разбираться в сбоях станет труднее.",
        ],
    ),
    (
        &["icmpv6"],
        [
            "ICMPv6 carries the control messages of IPv6. It also replaces ARP and announces routers, so IPv6 cannot work without it.",
            "ICMPv6 transporte les messages de contrôle d'IPv6. Il remplace aussi ARP et annonce les routeurs, si bien qu'IPv6 ne peut pas fonctionner sans lui.",
            "ICMPv6 transporta los mensajes de control de IPv6. También sustituye a ARP y anuncia los routers, así que IPv6 no puede funcionar sin él.",
            "ICMPv6 überträgt die Kontrollnachrichten von IPv6. Es ersetzt auch ARP und kündigt Router an, daher kann IPv6 ohne ICMPv6 nicht funktionieren.",
            "ICMPv6 передаёт служебные сообщения IPv6. Он также заменяет ARP и объявляет о маршрутизаторах, поэтому без него IPv6 работать не может.",
        ],
    ),
    (
        &["tcp"],
        [
            "TCP opens a connection between two programs and delivers the data complete and in order, sending again what gets lost.",
            "TCP ouvre une connexion entre deux programmes et livre les données complètes et dans l'ordre, en renvoyant ce qui se perd.",
            "TCP abre una conexión entre dos programas y entrega los datos completos y en orden, reenviando lo que se pierde.",
            "TCP öffnet eine Verbindung zwischen zwei Programmen und liefert die Daten vollständig und in der richtigen Reihenfolge; Verlorenes wird erneut gesendet.",
            "TCP открывает соединение между двумя программами и доставляет данные полностью и по порядку, повторно отправляя потерянное.",
        ],
    ),
    (
        &["udp"],
        [
            "UDP sends independent messages without opening a connection or checking that they arrive. It suits short exchanges, voice and games.",
            "UDP envoie des messages indépendants, sans ouvrir de connexion ni vérifier leur arrivée. Il convient aux échanges courts, à la voix et aux jeux.",
            "UDP envía mensajes independientes sin abrir una conexión ni comprobar que lleguen. Es adecuado para intercambios cortos, voz y juegos.",
            "UDP sendet unabhängige Nachrichten, ohne eine Verbindung zu öffnen oder ihre Ankunft zu prüfen. Es eignet sich für kurze Austausche, Sprache und Spiele.",
            "UDP отправляет независимые сообщения, не открывая соединения и не проверяя их доставку. Он подходит для коротких обменов, голосовой связи и игр.",
        ],
    ),
    (
        &["dns"],
        [
            "DNS translates names such as example.com into IP addresses. When it fails, sites seem unreachable although the network works.",
            "DNS traduit les noms comme example.com en adresses IP. Quand il échoue, les sites semblent injoignables alors que le réseau fonctionne.",
            "DNS traduce nombres como example.com a direcciones IP. Cuando falla, los sitios parecen inaccesibles aunque la red funcione.",
            "DNS übersetzt Namen wie example.com in IP-Adressen. Wenn es ausfällt, scheinen Websites unerreichbar, obwohl das Netz funktioniert.",
            "DNS переводит имена вроде example.com в IP-адреса. Когда он не работает, сайты кажутся недоступными, хотя сеть исправна.",
        ],
    ),
    (
        &["mdns"],
        [
            "mDNS finds devices such as printers by name on the local network, without a DNS server.",
            "mDNS trouve des appareils comme les imprimantes par leur nom sur le réseau local, sans serveur DNS.",
            "mDNS encuentra dispositivos como las impresoras por su nombre en la red local, sin servidor DNS.",
            "mDNS findet Geräte wie Drucker anhand ihres Namens im lokalen Netz, ohne DNS-Server.",
            "mDNS находит в локальной сети устройства, например принтеры, по имени и без DNS-сервера.",
        ],
    ),
    (
        &["llmnr"],
        [
            "LLMNR lets Windows machines look up names on the local network when DNS has no answer.",
            "LLMNR permet aux machines Windows de chercher des noms sur le réseau local quand le DNS n'a pas de réponse.",
            "LLMNR permite a las máquinas Windows buscar nombres en la red local cuando DNS no tiene respuesta.",
            "Mit LLMNR suchen Windows-Rechner Namen im lokalen Netz, wenn DNS keine Antwort hat.",
            "LLMNR позволяет компьютерам с Windows искать имена в локальной сети, когда у DNS нет ответа.",
        ],
    ),
    (
        &["dhcp", "bootp"],
        [
            "DHCP automatically gives a device its IP address, its gateway and its DNS servers when it joins the network.",
            "DHCP attribue automatiquement à un appareil son adresse IP, sa passerelle et ses serveurs DNS quand il rejoint le réseau.",
            "DHCP da automáticamente a un dispositivo su dirección IP, su puerta de enlace y sus servidores DNS cuando se une a la red.",
            "DHCP gibt einem Gerät automatisch seine IP-Adresse, sein Gateway und seine DNS-Server, wenn es dem Netz beitritt.",
            "DHCP автоматически выдаёт устройству IP-адрес, шлюз и DNS-серверы, когда оно подключается к сети.",
        ],
    ),
    (
        &["http"],
        [
            "HTTP is the protocol of the web: a client asks for a resource, a server answers. Here it is not encrypted, so anyone on the path can read it.",
            "HTTP est le protocole du web\u{a0}: un client demande une ressource, un serveur répond. Ici il n'est pas chiffré, donc lisible par quiconque se trouve sur le chemin.",
            "HTTP es el protocolo de la web: un cliente pide un recurso y un servidor responde. Aquí no está cifrado, así que cualquiera que esté en el camino puede leerlo.",
            "HTTP ist das Protokoll des Webs: Ein Client fragt nach einer Ressource, ein Server antwortet. Hier ist es nicht verschlüsselt, also kann jeder auf dem Weg mitlesen.",
            "HTTP — это протокол веба: клиент запрашивает ресурс, сервер отвечает. Здесь он не зашифрован, поэтому его может прочитать любой, кто находится на пути.",
        ],
    ),
    (
        &["tls", "ssl"],
        [
            "TLS encrypts an exchange and proves the server's identity; HTTPS is HTTP inside TLS. Only the opening messages can be partly read.",
            "TLS chiffre un échange et prouve l'identité du serveur\u{a0}; HTTPS, c'est HTTP dans TLS. Seuls les messages d'ouverture sont en partie lisibles.",
            "TLS cifra un intercambio y demuestra la identidad del servidor; HTTPS es HTTP dentro de TLS. Solo los mensajes iniciales se pueden leer en parte.",
            "TLS verschlüsselt einen Austausch und weist die Identität des Servers nach; HTTPS ist HTTP innerhalb von TLS. Nur die ersten Nachrichten sind teilweise lesbar.",
            "TLS шифрует обмен и подтверждает подлинность сервера; HTTPS — это HTTP внутри TLS. Частично прочитать можно только начальные сообщения.",
        ],
    ),
    (
        &["quic"],
        [
            "QUIC combines transport and encryption over UDP to open connections faster than TCP and TLS. HTTP/3 uses it.",
            "QUIC réunit transport et chiffrement au-dessus d'UDP pour ouvrir les connexions plus vite que TCP et TLS. HTTP/3 l'utilise.",
            "QUIC combina transporte y cifrado sobre UDP para abrir conexiones más rápido que TCP y TLS. HTTP/3 lo utiliza.",
            "QUIC vereint Transport und Verschlüsselung über UDP, um Verbindungen schneller zu öffnen als TCP und TLS. HTTP/3 verwendet es.",
            "QUIC объединяет транспорт и шифрование поверх UDP, чтобы открывать соединения быстрее, чем TCP и TLS. Его использует HTTP/3.",
        ],
    ),
    (
        &["sll", "Linux cooked capture"],
        [
            "Linux writes this header in place of the Ethernet one when capturing on all interfaces at once. It was never on the network.",
            "Linux écrit cet en-tête à la place de celui d'Ethernet quand on capture sur toutes les interfaces à la fois. Il n'a jamais circulé sur le réseau.",
            "Linux escribe esta cabecera en lugar de la de Ethernet cuando se captura en todas las interfaces a la vez. Nunca circuló por la red.",
            "Linux schreibt diesen Header anstelle des Ethernet-Headers, wenn auf allen Schnittstellen zugleich mitgeschnitten wird. Er war nie im Netz unterwegs.",
            "Linux записывает этот заголовок вместо заголовка Ethernet, когда захват идёт сразу на всех интерфейсах. По сети он никогда не передавался.",
        ],
    ),
    (
        &["null", "Loopback"],
        [
            "This header, added by the capture, precedes traffic that a machine sends to itself. It only says whether IPv4 or IPv6 follows.",
            "Cet en-tête, ajouté par la capture, précède le trafic qu'une machine s'envoie à elle-même. Il dit seulement si la suite est de l'IPv4 ou de l'IPv6.",
            "Esta cabecera, añadida por la captura, precede al tráfico que una máquina se envía a sí misma. Solo indica si lo que sigue es IPv4 o IPv6.",
            "Dieser von der Aufzeichnung hinzugefügte Header steht vor dem Verkehr, den ein Rechner an sich selbst sendet. Er sagt nur, ob IPv4 oder IPv6 folgt.",
            "Этот заголовок, добавленный при захвате, стоит перед трафиком, который машина отправляет самой себе. Он лишь указывает, что следует дальше: IPv4 или IPv6.",
        ],
    ),
    (
        &["raw", "Raw IP"],
        [
            "The capture starts directly with the IP packet, without any local network header. This is usual on VPN and mobile interfaces.",
            "La capture commence directement au paquet IP, sans en-tête de réseau local. C'est habituel sur les interfaces VPN et mobiles.",
            "La captura empieza directamente en el paquete IP, sin cabecera de red local. Es habitual en las interfaces VPN y móviles.",
            "Die Aufzeichnung beginnt direkt mit dem IP-Paket, ohne Header des lokalen Netzes. Das ist bei VPN- und Mobilfunkschnittstellen üblich.",
            "Захват начинается сразу с пакета IP, без заголовка локальной сети. Это обычно для интерфейсов VPN и мобильной связи.",
        ],
    ),
    (
        &["ipv6.hopopts"],
        [
            "This IPv6 extension header holds options meant for every router on the path.",
            "Cet en-tête d'extension IPv6 contient des options destinées à tous les routeurs du chemin.",
            "Esta cabecera de extensión IPv6 contiene opciones destinadas a todos los routers del camino.",
            "Dieser IPv6-Erweiterungsheader enthält Optionen für jeden Router auf dem Weg.",
            "Этот заголовок расширения IPv6 содержит параметры для каждого маршрутизатора на пути.",
        ],
    ),
    (
        &["ipv6.dstopts"],
        [
            "This IPv6 extension header holds options meant for the destination only.",
            "Cet en-tête d'extension IPv6 contient des options destinées uniquement au destinataire.",
            "Esta cabecera de extensión IPv6 contiene opciones destinadas solo al destinatario.",
            "Dieser IPv6-Erweiterungsheader enthält Optionen, die nur für das Ziel bestimmt sind.",
            "Этот заголовок расширения IPv6 содержит параметры только для получателя.",
        ],
    ),
    (
        &["ipv6.routing"],
        [
            "This IPv6 extension header lists points the packet must pass through.",
            "Cet en-tête d'extension IPv6 liste des points de passage imposés au paquet.",
            "Esta cabecera de extensión IPv6 enumera puntos por los que debe pasar el paquete.",
            "Dieser IPv6-Erweiterungsheader nennt Punkte, die das Paket durchlaufen muss.",
            "Этот заголовок расширения IPv6 перечисляет точки, через которые должен пройти пакет.",
        ],
    ),
    (
        &["ipv6.fraghdr"],
        [
            "This IPv6 extension header is present when the sender split the packet into fragments.",
            "Cet en-tête d'extension IPv6 est présent quand l'émetteur a découpé le paquet en fragments.",
            "Esta cabecera de extensión IPv6 está presente cuando el emisor dividió el paquete en fragmentos.",
            "Dieser IPv6-Erweiterungsheader ist vorhanden, wenn der Absender das Paket in Fragmente zerlegt hat.",
            "Этот заголовок расширения IPv6 присутствует, если отправитель разделил пакет на фрагменты.",
        ],
    ),
    (
        &["ah"],
        [
            "AH, part of IPsec, proves that a packet was not changed on the way. It does not encrypt it.",
            "AH, qui fait partie d'IPsec, prouve qu'un paquet n'a pas été modifié en route. Il ne le chiffre pas.",
            "AH, que forma parte de IPsec, demuestra que un paquete no se modificó por el camino. No lo cifra.",
            "AH, ein Teil von IPsec, weist nach, dass ein Paket unterwegs nicht verändert wurde. Es verschlüsselt das Paket nicht.",
            "AH, часть IPsec, подтверждает, что пакет не изменился в пути. Он его не шифрует.",
        ],
    ),
    (
        &["ntp"],
        [
            "NTP sets the clock of a machine from a time server. A wrong clock makes secure sites and logins fail.",
            "NTP met une machine à l'heure à partir d'un serveur de temps. Une horloge fausse fait échouer les sites sécurisés et les connexions aux comptes.",
            "NTP pone en hora un equipo a partir de un servidor de tiempo. Un reloj equivocado hace fallar los sitios seguros y los inicios de sesión.",
            "NTP stellt die Uhr eines Geräts nach einem Zeitserver. Mit einer falschen Uhr scheitern sichere Websites und Anmeldungen.",
            "NTP выставляет часы компьютера по серверу времени. Из-за неверных часов не открываются защищённые сайты и не работает вход в учётные записи.",
        ],
    ),
    (
        &["igmp"],
        [
            "With IGMP, devices tell routers which multicast groups they want to receive, such as television channels.",
            "Avec IGMP, les machines indiquent aux routeurs les groupes multicast qu'elles veulent recevoir, comme des chaînes de télévision.",
            "Con IGMP, los dispositivos indican a los routers qué grupos multicast quieren recibir, como canales de televisión.",
            "Mit IGMP teilen Geräte den Routern mit, welche Multicast-Gruppen sie empfangen möchten, etwa Fernsehsender.",
            "С помощью IGMP устройства сообщают маршрутизаторам, какие группы multicast им нужны, например телеканалы.",
        ],
    ),
    (
        &["wg"],
        [
            "WireGuard is a VPN: it carries the traffic of a machine in an encrypted tunnel. Only the two ends can read it.",
            "WireGuard est un VPN\u{a0}: il transporte le trafic d'une machine dans un tunnel chiffré. Seuls les deux bouts peuvent le lire.",
            "WireGuard es una VPN: lleva el tráfico de un equipo por un túnel cifrado. Solo los dos extremos pueden leerlo.",
            "WireGuard ist ein VPN: Es überträgt den Datenverkehr eines Geräts in einem verschlüsselten Tunnel. Nur die beiden Enden können ihn lesen.",
            "WireGuard — это VPN: он передаёт трафик устройства по зашифрованному туннелю. Прочитать его могут только две стороны.",
        ],
    ),
    (
        &["vxlan"],
        [
            "VXLAN makes distant machines appear to be on the same local network. It is common in data centers and does not encrypt anything.",
            "VXLAN fait comme si des machines éloignées étaient sur le même réseau local. Il est courant dans les centres de données et ne chiffre rien.",
            "VXLAN hace que equipos lejanos parezcan estar en la misma red local. Es común en los centros de datos y no cifra nada.",
            "VXLAN lässt entfernte Geräte so wirken, als wären sie im selben lokalen Netz. Es ist in Rechenzentren üblich und verschlüsselt nichts.",
            "VXLAN объединяет удалённые устройства как бы в одну локальную сеть. Он распространён в центрах обработки данных и ничего не шифрует.",
        ],
    ),
    (
        &["gre"],
        [
            "GRE puts a packet inside another one to carry it between two networks. It does not encrypt anything.",
            "GRE place un paquet dans un autre pour le transporter entre deux réseaux. Il ne chiffre rien.",
            "GRE mete un paquete dentro de otro para llevarlo entre dos redes. No cifra nada.",
            "GRE steckt ein Paket in ein anderes, um es zwischen zwei Netzen zu übertragen. Es verschlüsselt nichts.",
            "GRE вкладывает один пакет в другой, чтобы передать его между двумя сетями. Он ничего не шифрует.",
        ],
    ),
    (
        &["ftp"],
        [
            "FTP transfers files between a client and a server. Nothing is encrypted, passwords included, unless both switch to TLS.",
            "FTP transfère des fichiers entre un client et un serveur. Rien n'est chiffré, mots de passe compris, sauf si les deux passent à TLS.",
            "FTP transfiere archivos entre un cliente y un servidor. Nada va cifrado, ni las contraseñas, salvo que ambos pasen a TLS.",
            "FTP überträgt Dateien zwischen Client und Server. Nichts ist verschlüsselt, auch Passwörter nicht, außer beide wechseln zu TLS.",
            "FTP передаёт файлы между клиентом и сервером. Ничего не шифруется, даже пароли, если стороны не перешли на TLS.",
        ],
    ),
    (
        &["smtp"],
        [
            "SMTP sends mail, from a mail program to a server and between servers.",
            "SMTP envoie les e-mails, d'un logiciel de messagerie à un serveur et entre serveurs.",
            "SMTP envía el correo, de un programa de correo a un servidor y entre servidores.",
            "SMTP versendet E-Mails, vom Mailprogramm an einen Server und zwischen Servern.",
            "SMTP отправляет почту: от почтовой программы серверу и между серверами.",
        ],
    ),
    (
        &["pop"],
        [
            "POP3 downloads mail from a server to one device.",
            "POP3 télécharge les e-mails d'un serveur vers un appareil.",
            "POP3 descarga el correo de un servidor a un dispositivo.",
            "POP3 lädt E-Mails von einem Server auf ein Gerät.",
            "POP3 загружает почту с сервера на одно устройство.",
        ],
    ),
    (
        &["imap"],
        [
            "IMAP reads mail that stays on the server, so that several devices see the same folders.",
            "IMAP lit les e-mails en les laissant sur le serveur\u{a0}: plusieurs appareils voient ainsi les mêmes dossiers.",
            "IMAP lee el correo que permanece en el servidor, así varios dispositivos ven las mismas carpetas.",
            "IMAP liest E-Mails, die auf dem Server bleiben; so sehen mehrere Geräte dieselben Ordner.",
            "IMAP читает почту, которая остаётся на сервере, поэтому разные устройства видят одни и те же папки.",
        ],
    ),
    (
        &["ssh"],
        [
            "SSH controls a machine remotely through an encrypted connection. Only the first messages can be read.",
            "SSH contrôle une machine à distance par une connexion chiffrée. Seuls les premiers messages sont lisibles.",
            "SSH controla un equipo a distancia mediante una conexión cifrada. Solo se pueden leer los primeros mensajes.",
            "SSH steuert einen Rechner aus der Ferne über eine verschlüsselte Verbindung. Nur die ersten Nachrichten sind lesbar.",
            "SSH управляет компьютером удалённо через зашифрованное соединение. Прочитать можно только первые сообщения.",
        ],
    ),
    (
        &["stun"],
        [
            "STUN tells a machine which address it has seen from the Internet. Calls and games use it to connect two players directly.",
            "STUN indique à une machine l'adresse sous laquelle on la voit depuis Internet. Les appels et les jeux s'en servent pour relier deux personnes directement.",
            "STUN indica a un equipo con qué dirección se le ve desde Internet. Las llamadas y los juegos lo usan para conectar a dos personas directamente.",
            "STUN teilt einem Gerät mit, unter welcher Adresse es im Internet sichtbar ist. Anrufe und Spiele verbinden damit zwei Personen direkt.",
            "STUN сообщает устройству, под каким адресом его видно из интернета. Звонки и игры используют его, чтобы соединить двух людей напрямую.",
        ],
    ),
    (
        &["rtp"],
        [
            "RTP carries sound and video in real time, during a call for example.",
            "RTP transporte le son et la vidéo en temps réel, par exemple pendant un appel.",
            "RTP transporta sonido y vídeo en tiempo real, por ejemplo durante una llamada.",
            "RTP überträgt Ton und Bild in Echtzeit, zum Beispiel bei einem Anruf.",
            "RTP передаёт звук и видео в реальном времени, например во время звонка.",
        ],
    ),
    (
        &["sip"],
        [
            "SIP sets up phone calls: it rings, answers and hangs up. The sound travels separately.",
            "SIP gère les appels téléphoniques\u{a0}: il fait sonner, décroche et raccroche. Le son passe à part.",
            "SIP gestiona las llamadas: hace sonar, descuelga y cuelga. El sonido va aparte.",
            "SIP steuert Anrufe: klingeln, abheben, auflegen. Der Ton wird getrennt übertragen.",
            "SIP управляет звонками: вызов, ответ, завершение. Звук передаётся отдельно.",
        ],
    ),
    (
        &["smb2"],
        [
            "SMB shares folders and printers, mostly between Windows machines.",
            "SMB partage des dossiers et des imprimantes, surtout entre machines Windows.",
            "SMB comparte carpetas e impresoras, sobre todo entre equipos Windows.",
            "SMB gibt Ordner und Drucker frei, vor allem zwischen Windows-Rechnern.",
            "SMB предоставляет общий доступ к папкам и принтерам, в основном между компьютерами с Windows.",
        ],
    ),
    (
        &["mqtt"],
        [
            "MQTT carries small messages between connected objects, such as sensors, and a server that hands them out.",
            "MQTT transporte de petits messages entre des objets connectés, comme des capteurs, et un serveur qui les distribue.",
            "MQTT lleva mensajes pequeños entre objetos conectados, como sensores, y un servidor que los reparte.",
            "MQTT überträgt kleine Nachrichten zwischen vernetzten Geräten, etwa Sensoren, und einem Server, der sie verteilt.",
            "MQTT передаёт небольшие сообщения между умными устройствами, например датчиками, и сервером, который их раздаёт.",
        ],
    ),
    (
        &["snmp"],
        [
            "SNMP monitors network equipment: traffic, temperature, failures.",
            "SNMP surveille les équipements du réseau\u{a0}: trafic, température, pannes.",
            "SNMP supervisa los equipos de red: tráfico, temperatura, averías.",
            "SNMP überwacht Netzwerkgeräte: Datenverkehr, Temperatur, Ausfälle.",
            "SNMP следит за сетевым оборудованием: трафик, температура, сбои.",
        ],
    ),
    (
        &["stp"],
        [
            "With STP, switches agree on which links to use, so that no frame turns in circles.",
            "Avec STP, les switchs se mettent d'accord sur les liaisons à utiliser, pour qu'aucune trame ne tourne en rond.",
            "Con STP, los switches acuerdan qué enlaces usar, para que ninguna trama dé vueltas sin fin.",
            "Mit STP einigen sich Switches auf die genutzten Verbindungen, damit kein Frame im Kreis läuft.",
            "С помощью STP коммутаторы договариваются, какие связи использовать, чтобы кадры не ходили по кругу.",
        ],
    ),
    (
        &["llc"],
        [
            "LLC says which protocol an older kind of Ethernet frame carries.",
            "LLC indique quel protocole transporte une trame Ethernet d'un ancien type.",
            "LLC indica qué protocolo lleva una trama Ethernet de un tipo antiguo.",
            "LLC gibt an, welches Protokoll ein Ethernet-Frame älterer Art enthält.",
            "LLC указывает, какой протокол несёт кадр Ethernet старого вида.",
        ],
    ),
    (
        &["lldp"],
        [
            "With LLDP, a device tells its name and port to the one at the other end of the cable. It shows where a machine is plugged in.",
            "Avec LLDP, un appareil donne son nom et son port à celui qui est à l'autre bout du câble. On voit ainsi où une machine est branchée.",
            "Con LLDP, un dispositivo dice su nombre y su puerto al del otro extremo del cable. Así se ve dónde está conectado un equipo.",
            "Mit LLDP nennt ein Gerät dem am anderen Kabelende seinen Namen und Port. So sieht man, wo ein Rechner angeschlossen ist.",
            "С помощью LLDP устройство сообщает соседу на другом конце кабеля своё имя и порт. Так видно, куда подключён компьютер.",
        ],
    ),
    (
        &["ssdp"],
        [
            "SSDP finds devices such as televisions, routers and speakers on the local network. It is part of UPnP.",
            "SSDP trouve des appareils comme les télévisions, les box et les enceintes sur le réseau local. Il fait partie d'UPnP.",
            "SSDP encuentra dispositivos como televisores, routers y altavoces en la red local. Forma parte de UPnP.",
            "SSDP findet Geräte wie Fernseher, Router und Lautsprecher im lokalen Netz. Es gehört zu UPnP.",
            "SSDP находит в локальной сети телевизоры, маршрутизаторы, колонки и другие устройства. Он входит в UPnP.",
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_case_does_not_matter() {
        let names: Vec<_> = PROTOCOLS.iter().flat_map(|(names, _)| *names).collect();
        for (i, name) in names.iter().enumerate() {
            assert!(!names[..i].iter().any(|n| n.eq_ignore_ascii_case(name)), "{name}");
        }
        for (_, texts) in PROTOCOLS {
            crate::assert_translated(texts);
        }
        assert_eq!(protocol_help("IPv4", Lang::En), protocol_help("ip", Lang::En));
        assert_eq!(protocol_help("nonsense", Lang::Fr), None);
    }
}
