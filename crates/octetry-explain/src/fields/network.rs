//! Link, network and transport layers.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    // Ethernet
    (
        "eth.dst",
        [
            "MAC address of the network card the frame is for; ff:ff:ff:ff:ff:ff means every device on the local network.",
            "Adresse MAC de la carte réseau destinataire de la trame\u{a0}; ff:ff:ff:ff:ff:ff désigne toutes les machines du réseau local.",
            "Dirección MAC de la tarjeta de red a la que va dirigida la trama; ff:ff:ff:ff:ff:ff designa todos los equipos de la red local.",
            "MAC-Adresse der Netzwerkkarte, für die der Frame bestimmt ist; ff:ff:ff:ff:ff:ff steht für alle Geräte im lokalen Netz.",
            "MAC-адрес сетевой карты, которой предназначен кадр; ff:ff:ff:ff:ff:ff означает все устройства локальной сети.",
        ],
    ),
    (
        "eth.src",
        [
            "MAC address of the network card that sent the frame on this local network, often the router for traffic coming from the Internet.",
            "Adresse MAC de la carte réseau qui a émis la trame sur ce réseau local, souvent le routeur pour le trafic venant d'Internet.",
            "Dirección MAC de la tarjeta de red que envió la trama en esta red local; a menudo es la del router cuando el tráfico viene de Internet.",
            "MAC-Adresse der Netzwerkkarte, die den Frame in diesem lokalen Netz gesendet hat; bei Verkehr aus dem Internet oft die des Routers.",
            "MAC-адрес сетевой карты, отправившей кадр в этой локальной сети; для трафика из интернета это часто маршрутизатор.",
        ],
    ),
    (
        "eth.addr",
        [
            "Source or destination MAC address; handy to filter all the traffic of one network card.",
            "Adresse MAC source ou destination\u{a0}; pratique pour filtrer tout le trafic d'une carte réseau.",
            "Dirección MAC de origen o de destino; práctica para filtrar todo el tráfico de una tarjeta de red.",
            "Quell- oder Ziel-MAC-Adresse; praktisch, um den gesamten Verkehr einer Netzwerkkarte zu filtern.",
            "MAC-адрес источника или назначения; удобен для фильтрации всего трафика одной сетевой карты.",
        ],
    ),
    (
        "eth.type",
        [
            "Says which protocol the frame carries, for example 0x0800 for IPv4 or 0x0806 for ARP.",
            "Indique le protocole transporté par la trame, par exemple 0x0800 pour IPv4 ou 0x0806 pour ARP.",
            "Indica qué protocolo transporta la trama, por ejemplo 0x0800 para IPv4 o 0x0806 para ARP.",
            "Gibt an, welches Protokoll der Frame transportiert, zum Beispiel 0x0800 für IPv4 oder 0x0806 für ARP.",
            "Показывает, какой протокол переносит кадр, например 0x0800 для IPv4 или 0x0806 для ARP.",
        ],
    ),
    (
        "eth.len",
        [
            "Number of data bytes in an old-style IEEE 802.3 frame, used in place of the protocol type.",
            "Nombre d'octets de données d'une trame IEEE 802.3 à l'ancienne, à la place du type de protocole.",
            "Número de bytes de datos de una trama IEEE 802.3 de estilo antiguo, en lugar del tipo de protocolo.",
            "Anzahl der Datenbytes in einem IEEE-802.3-Frame alter Art, anstelle des Protokolltyps.",
            "Число байтов данных в кадре IEEE 802.3 старого образца; указывается вместо типа протокола.",
        ],
    ),
    (
        "eth.padding",
        [
            "Filler added so that a short frame reaches the minimum Ethernet size; it carries no information.",
            "Remplissage ajouté pour qu'une trame courte atteigne la taille minimale d'Ethernet\u{a0}; il ne porte aucune information.",
            "Relleno añadido para que una trama corta alcance el tamaño mínimo de Ethernet; no contiene información.",
            "Füllbytes, damit ein kurzer Frame die Mindestgröße von Ethernet erreicht; sie enthalten keine Information.",
            "Заполнение, которое доводит короткий кадр до минимального размера Ethernet; информации оно не несёт.",
        ],
    ),
    (
        "sll.pkttype",
        [
            "Says how the capturing machine saw the packet: addressed to it, broadcast, sent by it or meant for another one.",
            "Indique comment la machine qui capture a vu le paquet\u{a0}: destiné à elle, diffusé à tous, envoyé par elle ou destiné à une autre.",
            "Indica cómo vio el paquete el equipo que captura: dirigido a él, difundido a todos, enviado por él o destinado a otro.",
            "Gibt an, wie der aufzeichnende Rechner das Paket gesehen hat: an ihn gerichtet, an alle gesendet, von ihm gesendet oder für einen anderen bestimmt.",
            "Показывает, каким увидел пакет компьютер, ведущий захват: адресован ему, разослан всем, отправлен им самим или предназначен другому.",
        ],
    ),
    (
        "sll.hatype",
        [
            "Kind of network interface; 1 means Ethernet.",
            "Type d'interface réseau\u{a0}; 1 correspond à Ethernet.",
            "Tipo de interfaz de red; 1 corresponde a Ethernet.",
            "Art der Netzwerkschnittstelle; 1 steht für Ethernet.",
            "Тип сетевого интерфейса; 1 означает Ethernet.",
        ],
    ),
    (
        "sll.halen",
        [
            "Length of the sender's hardware address in bytes; 6 for a MAC address.",
            "Longueur de l'adresse matérielle de l'émetteur en octets\u{a0}; 6 pour une adresse MAC.",
            "Longitud en bytes de la dirección de hardware del emisor; 6 para una dirección MAC.",
            "Länge der Hardwareadresse des Absenders in Bytes; 6 bei einer MAC-Adresse.",
            "Длина аппаратного адреса отправителя в байтах; 6 для MAC-адреса.",
        ],
    ),
    (
        "sll.src.eth",
        [
            "MAC address of the sender; this capture format does not keep the one of the receiver.",
            "Adresse MAC de l'émetteur\u{a0}; ce format de capture ne conserve pas celle du destinataire.",
            "Dirección MAC del emisor; este formato de captura no conserva la del destinatario.",
            "MAC-Adresse des Absenders; dieses Aufzeichnungsformat speichert die des Empfängers nicht.",
            "MAC-адрес отправителя; адрес получателя этот формат захвата не сохраняет.",
        ],
    ),
    (
        "sll.src.other",
        [
            "Hardware address of the sender, when it is not a MAC address.",
            "Adresse matérielle de l'émetteur, quand ce n'est pas une adresse MAC.",
            "Dirección de hardware del emisor, cuando no es una dirección MAC.",
            "Hardwareadresse des Absenders, wenn es keine MAC-Adresse ist.",
            "Аппаратный адрес отправителя, если это не MAC-адрес.",
        ],
    ),
    (
        "sll.etype",
        [
            "Says which protocol follows, for example 0x0800 for IPv4.",
            "Indique le protocole qui suit, par exemple 0x0800 pour IPv4.",
            "Indica qué protocolo viene a continuación, por ejemplo 0x0800 para IPv4.",
            "Gibt an, welches Protokoll folgt, zum Beispiel 0x0800 für IPv4.",
            "Показывает, какой протокол идёт дальше, например 0x0800 для IPv4.",
        ],
    ),
    (
        "sll.ifindex",
        [
            "Number of the interface on which the packet was captured; useful when several were captured together.",
            "Numéro de l'interface sur laquelle le paquet a été capturé\u{a0}; utile quand plusieurs ont été capturées ensemble.",
            "Número de la interfaz en la que se capturó el paquete; útil cuando se capturaron varias a la vez.",
            "Nummer der Schnittstelle, an der das Paket aufgezeichnet wurde; nützlich, wenn mehrere gleichzeitig aufgezeichnet wurden.",
            "Номер интерфейса, на котором захвачен пакет; полезен, когда захват шёл сразу на нескольких.",
        ],
    ),
    (
        "null.family",
        [
            "Says which protocol follows, IPv4 or IPv6; the numbers depend on the system that captured.",
            "Indique le protocole qui suit, IPv4 ou IPv6\u{a0}; les numéros dépendent du système qui a capturé.",
            "Indica qué protocolo viene a continuación, IPv4 o IPv6; los números dependen del sistema que hizo la captura.",
            "Gibt an, welches Protokoll folgt, IPv4 oder IPv6; die Nummern hängen vom aufzeichnenden System ab.",
            "Показывает, какой протокол идёт дальше, IPv4 или IPv6; номера зависят от системы, на которой шёл захват.",
        ],
    ),
    // VLAN
    (
        "vlan.id",
        [
            "Number of the virtual network (VLAN) the frame belongs to; check it when two devices on the same switch cannot see each other.",
            "Numéro du réseau virtuel (VLAN) auquel appartient la trame\u{a0}; à vérifier quand deux machines du même commutateur ne se voient pas.",
            "Número de la red virtual (VLAN) a la que pertenece la trama; conviene revisarlo cuando dos equipos del mismo switch no se ven.",
            "Nummer des virtuellen Netzes (VLAN), zu dem der Frame gehört; zu prüfen, wenn sich zwei Geräte am selben Switch nicht sehen.",
            "Номер виртуальной сети (VLAN), к которой относится кадр; его стоит проверить, если два устройства на одном коммутаторе не видят друг друга.",
        ],
    ),
    (
        "vlan.priority",
        [
            "Priority from 0 to 7 that switches may use to favor some traffic, such as voice.",
            "Priorité de 0 à 7 dont les commutateurs peuvent se servir pour favoriser certains flux, comme la voix.",
            "Prioridad de 0 a 7 que los switches pueden usar para favorecer cierto tráfico, como la voz.",
            "Priorität von 0 bis 7, mit der Switches bestimmten Verkehr bevorzugen können, etwa Sprache.",
            "Приоритет от 0 до 7, по которому коммутаторы могут отдавать предпочтение части трафика, например голосу.",
        ],
    ),
    (
        "vlan.dei",
        [
            "Marks a frame that may be dropped first when the network is congested.",
            "Marque une trame qui peut être supprimée en premier en cas de congestion du réseau.",
            "Marca una trama que puede descartarse primero cuando la red está congestionada.",
            "Kennzeichnet einen Frame, der bei Überlastung des Netzes zuerst verworfen werden darf.",
            "Помечает кадр, который можно отбросить первым при перегрузке сети.",
        ],
    ),
    (
        "vlan.etype",
        [
            "Says which protocol follows the VLAN tag, like the EtherType of an ordinary frame.",
            "Indique le protocole qui suit l'étiquette VLAN, comme l'EtherType d'une trame ordinaire.",
            "Indica qué protocolo sigue a la etiqueta VLAN, como el EtherType de una trama normal.",
            "Gibt an, welches Protokoll auf das VLAN-Tag folgt, wie der EtherType eines gewöhnlichen Frames.",
            "Показывает, какой протокол следует за тегом VLAN, как EtherType в обычном кадре.",
        ],
    ),
    (
        "vlan.len",
        [
            "Number of data bytes after the VLAN tag, when the frame gives a length instead of a type.",
            "Nombre d'octets de données après l'étiquette VLAN, quand la trame donne une longueur au lieu d'un type.",
            "Número de bytes de datos tras la etiqueta VLAN, cuando la trama indica una longitud en lugar de un tipo.",
            "Anzahl der Datenbytes nach dem VLAN-Tag, wenn der Frame eine Länge statt eines Typs angibt.",
            "Число байтов данных после тега VLAN, если в кадре указана длина, а не тип.",
        ],
    ),
    // ARP
    (
        "arp.hw.type",
        [
            "Kind of local network the hardware addresses belong to; 1 means Ethernet.",
            "Type de réseau local auquel appartiennent les adresses matérielles\u{a0}; 1 correspond à Ethernet.",
            "Tipo de red local al que pertenecen las direcciones de hardware; 1 corresponde a Ethernet.",
            "Art des lokalen Netzes, zu dem die Hardwareadressen gehören; 1 steht für Ethernet.",
            "Тип локальной сети, к которой относятся аппаратные адреса; 1 означает Ethernet.",
        ],
    ),
    (
        "arp.proto.type",
        [
            "Kind of address being looked up; 0x0800 means IPv4.",
            "Type d'adresse recherchée\u{a0}; 0x0800 correspond à IPv4.",
            "Tipo de dirección que se busca; 0x0800 corresponde a IPv4.",
            "Art der gesuchten Adresse; 0x0800 steht für IPv4.",
            "Тип искомого адреса; 0x0800 означает IPv4.",
        ],
    ),
    (
        "arp.hw.size",
        [
            "Length of a hardware address in bytes; 6 for a MAC address.",
            "Longueur d'une adresse matérielle en octets\u{a0}; 6 pour une adresse MAC.",
            "Longitud en bytes de una dirección de hardware; 6 para una dirección MAC.",
            "Länge einer Hardwareadresse in Bytes; 6 bei einer MAC-Adresse.",
            "Длина аппаратного адреса в байтах; 6 для MAC-адреса.",
        ],
    ),
    (
        "arp.proto.size",
        [
            "Length of a protocol address in bytes; 4 for IPv4.",
            "Longueur d'une adresse de protocole en octets\u{a0}; 4 pour IPv4.",
            "Longitud en bytes de una dirección de protocolo; 4 para IPv4.",
            "Länge einer Protokolladresse in Bytes; 4 bei IPv4.",
            "Длина адреса протокола в байтах; 4 для IPv4.",
        ],
    ),
    (
        "arp.opcode",
        [
            "Says whether this is a question (1, request) or an answer (2, reply).",
            "Indique s'il s'agit d'une question (1, requête) ou d'une réponse (2).",
            "Indica si se trata de una pregunta (1, request) o de una respuesta (2, reply).",
            "Gibt an, ob es sich um eine Frage (1, Request) oder eine Antwort (2, Reply) handelt.",
            "Показывает, вопрос это (1, request) или ответ (2, reply).",
        ],
    ),
    (
        "arp.src.hw_mac",
        [
            "MAC address the sender declares as its own; this is the answer in a reply.",
            "Adresse MAC que l'émetteur déclare comme la sienne\u{a0}; c'est l'information utile d'une réponse.",
            "Dirección MAC que el emisor declara como suya; en una respuesta, es el dato que se buscaba.",
            "MAC-Adresse, die der Absender als seine eigene angibt; in einer Antwort ist das die gesuchte Information.",
            "MAC-адрес, который отправитель объявляет своим; в ответе это и есть искомые сведения.",
        ],
    ),
    (
        "arp.src.proto_ipv4",
        [
            "IPv4 address the sender declares as its own; two MAC addresses declaring the same one may reveal an address conflict.",
            "Adresse IPv4 que l'émetteur déclare comme la sienne\u{a0}; deux adresses MAC qui déclarent la même peuvent révéler un conflit d'adresses.",
            "Dirección IPv4 que el emisor declara como suya; si dos direcciones MAC declaran la misma, puede haber un conflicto de direcciones.",
            "IPv4-Adresse, die der Absender als seine eigene angibt; geben zwei MAC-Adressen dieselbe an, kann das auf einen Adresskonflikt hinweisen.",
            "IPv4-адрес, который отправитель объявляет своим; если один и тот же адрес объявляют два MAC-адреса, это может указывать на конфликт адресов.",
        ],
    ),
    (
        "arp.dst.hw_mac",
        [
            "MAC address of the target; usually all zeros in a request, because it is what the sender is looking for.",
            "Adresse MAC de la cible\u{a0}; généralement à zéro dans une requête, puisque c'est elle qu'on cherche.",
            "Dirección MAC del objetivo; suele estar a cero en una solicitud, porque es lo que busca el emisor.",
            "MAC-Adresse des Ziels; in einer Anfrage meist nur Nullen, denn genau sie wird gesucht.",
            "MAC-адрес цели; в запросе обычно состоит из нулей, ведь именно его ищет отправитель.",
        ],
    ),
    (
        "arp.dst.proto_ipv4",
        [
            "IPv4 address being looked up in a request, or address of the asker in a reply.",
            "Adresse IPv4 recherchée dans une requête, ou adresse du demandeur dans une réponse.",
            "Dirección IPv4 que se busca en una solicitud, o dirección de quien preguntó en una respuesta.",
            "In einer Anfrage die gesuchte IPv4-Adresse, in einer Antwort die Adresse des Fragenden.",
            "В запросе это искомый IPv4-адрес, в ответе — адрес того, кто спрашивал.",
        ],
    ),
    (
        "arp.src.hw",
        [
            "Hardware address the sender declares as its own.",
            "Adresse matérielle que l'émetteur déclare comme la sienne.",
            "Dirección de hardware que el emisor declara como suya.",
            "Hardwareadresse, die der Absender als seine eigene angibt.",
            "Аппаратный адрес, который отправитель объявляет своим.",
        ],
    ),
    (
        "arp.src.proto",
        [
            "Protocol address the sender declares as its own.",
            "Adresse de protocole que l'émetteur déclare comme la sienne.",
            "Dirección de protocolo que el emisor declara como suya.",
            "Protokolladresse, die der Absender als seine eigene angibt.",
            "Адрес протокола, который отправитель объявляет своим.",
        ],
    ),
    (
        "arp.dst.hw",
        [
            "Hardware address of the target, unknown in a request.",
            "Adresse matérielle de la cible, inconnue dans une requête.",
            "Dirección de hardware del objetivo, desconocida en una solicitud.",
            "Hardwareadresse des Ziels, in einer Anfrage unbekannt.",
            "Аппаратный адрес цели, в запросе неизвестен.",
        ],
    ),
    (
        "arp.dst.proto",
        [
            "Protocol address of the target.",
            "Adresse de protocole de la cible.",
            "Dirección de protocolo del objetivo.",
            "Protokolladresse des Ziels.",
            "Адрес протокола цели.",
        ],
    ),
    (
        "arp.isgratuitous",
        [
            "True when a device announces its own address without being asked, for example when it joins the network.",
            "Vrai quand une machine annonce sa propre adresse sans qu'on la lui demande, par exemple en rejoignant le réseau.",
            "Verdadero cuando un equipo anuncia su propia dirección sin que se la pidan, por ejemplo al unirse a la red.",
            "Wahr, wenn ein Gerät seine eigene Adresse ungefragt bekannt gibt, zum Beispiel beim Beitritt zum Netz.",
            "Истина, если устройство объявляет свой адрес без запроса, например при подключении к сети.",
        ],
    ),
    (
        "arp.isprobe",
        [
            "True when a device checks that an address is free before using it.",
            "Vrai quand une machine vérifie qu'une adresse est libre avant de l'utiliser.",
            "Verdadero cuando un equipo comprueba que una dirección está libre antes de usarla.",
            "Wahr, wenn ein Gerät prüft, ob eine Adresse frei ist, bevor es sie benutzt.",
            "Истина, если устройство проверяет, свободен ли адрес, прежде чем его использовать.",
        ],
    ),
    // IPv4
    (
        "ip.version",
        [
            "Version of the IP protocol; always 4 here.",
            "Version du protocole IP\u{a0}; toujours 4 ici.",
            "Versión del protocolo IP; aquí siempre 4.",
            "Version des IP-Protokolls; hier immer 4.",
            "Версия протокола IP; здесь всегда 4.",
        ],
    ),
    (
        "ip.hdr_len",
        [
            "Size of the IPv4 header in bytes; more than 20 means that options are present.",
            "Taille de l'en-tête IPv4 en octets\u{a0}; au-delà de 20, des options sont présentes.",
            "Tamaño de la cabecera IPv4 en bytes; más de 20 significa que hay opciones.",
            "Größe des IPv4-Headers in Bytes; mehr als 20 bedeutet, dass Optionen vorhanden sind.",
            "Размер заголовка IPv4 в байтах; больше 20 означает, что есть опции.",
        ],
    ),
    (
        "ip.dsfield",
        [
            "Byte holding the traffic class (DSCP) and the congestion bits (ECN).",
            "Octet qui contient la classe de trafic (DSCP) et les bits de congestion (ECN).",
            "Byte que contiene la clase de tráfico (DSCP) y los bits de congestión (ECN).",
            "Byte mit der Verkehrsklasse (DSCP) und den Überlastungsbits (ECN).",
            "Байт, в котором хранятся класс трафика (DSCP) и биты перегрузки (ECN).",
        ],
    ),
    (
        "ip.dsfield.dscp",
        [
            "Traffic class that routers may use to favor some packets, such as voice; look at it when quality of service seems ignored.",
            "Classe de trafic dont les routeurs peuvent se servir pour favoriser certains paquets, comme la voix\u{a0}; à regarder quand la qualité de service semble ignorée.",
            "Clase de tráfico que los routers pueden usar para favorecer ciertos paquetes, como la voz; conviene mirarla cuando la calidad de servicio parece ignorarse.",
            "Verkehrsklasse, mit der Router bestimmte Pakete bevorzugen können, etwa Sprache; einen Blick wert, wenn Quality of Service scheinbar ignoriert wird.",
            "Класс трафика, по которому маршрутизаторы могут отдавать предпочтение части пакетов, например голосу; на него стоит взглянуть, если качество обслуживания как будто не соблюдается.",
        ],
    ),
    (
        "ip.dsfield.ecn",
        [
            "Lets a router signal congestion without dropping the packet; the value 3 (CE) means congestion was met on the way.",
            "Permet à un routeur de signaler une congestion sans supprimer le paquet\u{a0}; la valeur 3 (CE) signifie qu'une congestion a été rencontrée en route.",
            "Permite a un router señalar una congestión sin descartar el paquete; el valor 3 (CE) significa que hubo congestión en el camino.",
            "Damit kann ein Router Überlastung melden, ohne das Paket zu verwerfen; der Wert 3 (CE) bedeutet, dass es unterwegs eine Überlastung gab.",
            "Позволяет маршрутизатору сообщить о перегрузке, не отбрасывая пакет; значение 3 (CE) означает, что в пути встретилась перегрузка.",
        ],
    ),
    (
        "ip.len",
        [
            "Size of the whole IP packet in bytes, header included, without the Ethernet header.",
            "Taille totale du paquet IP en octets, en-tête compris, sans l'en-tête Ethernet.",
            "Tamaño de todo el paquete IP en bytes, cabecera incluida, sin la cabecera Ethernet.",
            "Größe des gesamten IP-Pakets in Bytes, einschließlich Header, ohne den Ethernet-Header.",
            "Размер всего IP-пакета в байтах вместе с его заголовком, но без заголовка Ethernet.",
        ],
    ),
    (
        "ip.id",
        [
            "Number shared by all the fragments of one packet, used to put them back together.",
            "Numéro commun à tous les fragments d'un même paquet, utilisé pour les réassembler.",
            "Número común a todos los fragmentos de un mismo paquete, que sirve para reensamblarlos.",
            "Nummer, die alle Fragmente eines Pakets gemeinsam haben; damit werden sie wieder zusammengesetzt.",
            "Номер, общий для всех фрагментов одного пакета; по нему их собирают обратно.",
        ],
    ),
    (
        "ip.flags",
        [
            "Three bits that control fragmentation, the splitting of a packet that is too large.",
            "Trois bits qui contrôlent la fragmentation, c'est-à-dire le découpage d'un paquet trop grand.",
            "Tres bits que controlan la fragmentación, es decir, la división de un paquete demasiado grande.",
            "Drei Bits, die die Fragmentierung steuern, also das Aufteilen eines zu großen Pakets.",
            "Три бита, управляющие фрагментацией, то есть разбиением слишком большого пакета.",
        ],
    ),
    (
        "ip.flags.rb",
        [
            "Reserved bit that should be 0.",
            "Bit réservé, qui devrait valoir 0.",
            "Bit reservado que debería valer 0.",
            "Reserviertes Bit, das 0 sein sollte.",
            "Зарезервированный бит, который должен быть равен 0.",
        ],
    ),
    (
        "ip.flags.df",
        [
            "Forbids routers to split the packet; one that is too large is then dropped, which can explain transfers that hang.",
            "Interdit aux routeurs de découper le paquet\u{a0}; s'il est trop grand, il est alors supprimé, ce qui peut expliquer des transferts bloqués.",
            "Prohíbe a los routers dividir el paquete; si es demasiado grande, se descarta, lo que puede explicar transferencias que se quedan bloqueadas.",
            "Verbietet Routern, das Paket aufzuteilen; ein zu großes wird dann verworfen, was hängende Übertragungen erklären kann.",
            "Запрещает маршрутизаторам разбивать пакет; слишком большой пакет тогда отбрасывается, чем можно объяснить зависшие передачи.",
        ],
    ),
    (
        "ip.flags.mf",
        [
            "Says that other fragments of the same packet follow.",
            "Indique que d'autres fragments du même paquet suivent.",
            "Indica que siguen otros fragmentos del mismo paquete.",
            "Gibt an, dass weitere Fragmente desselben Pakets folgen.",
            "Показывает, что дальше идут другие фрагменты того же пакета.",
        ],
    ),
    (
        "ip.frag_offset",
        [
            "Position in bytes of this fragment within the original packet; 0 for a packet that is not split.",
            "Position en octets de ce fragment dans le paquet d'origine\u{a0}; 0 pour un paquet non découpé.",
            "Posición en bytes de este fragmento dentro del paquete original; 0 para un paquete sin dividir.",
            "Position dieses Fragments im ursprünglichen Paket in Bytes; 0 bei einem nicht aufgeteilten Paket.",
            "Позиция этого фрагмента в исходном пакете в байтах; 0 для неразбитого пакета.",
        ],
    ),
    (
        "ip.ttl",
        [
            "Number of routers the packet may still cross; each router lowers it by one, which prevents endless loops.",
            "Nombre de routeurs que le paquet peut encore traverser\u{a0}; chaque routeur le diminue de un, ce qui évite les boucles sans fin.",
            "Número de routers que el paquete aún puede atravesar; cada router le resta uno, lo que evita bucles sin fin.",
            "Anzahl der Router, die das Paket noch durchqueren darf; jeder Router verringert sie um eins, was Endlosschleifen verhindert.",
            "Число маршрутизаторов, через которые пакет ещё может пройти; каждый уменьшает его на единицу, что не даёт пакету ходить по кругу бесконечно.",
        ],
    ),
    (
        "ip.proto",
        [
            "Says which protocol the packet carries, for example 6 for TCP, 17 for UDP or 1 for ICMP.",
            "Indique le protocole transporté par le paquet, par exemple 6 pour TCP, 17 pour UDP ou 1 pour ICMP.",
            "Indica qué protocolo transporta el paquete, por ejemplo 6 para TCP, 17 para UDP o 1 para ICMP.",
            "Gibt an, welches Protokoll das Paket transportiert, zum Beispiel 6 für TCP, 17 für UDP oder 1 für ICMP.",
            "Показывает, какой протокол переносит пакет, например 6 для TCP, 17 для UDP или 1 для ICMP.",
        ],
    ),
    (
        "ip.checksum",
        [
            "Control value used to detect damage in the IPv4 header; it does not cover the data.",
            "Somme de contrôle qui sert à détecter une altération de l'en-tête IPv4\u{a0}; elle ne couvre pas les données.",
            "Suma de comprobación que sirve para detectar daños en la cabecera IPv4; no cubre los datos.",
            "Prüfsumme, mit der sich Schäden am IPv4-Header erkennen lassen; die Daten deckt sie nicht ab.",
            "Контрольная сумма для обнаружения повреждений в заголовке IPv4; данные она не охватывает.",
        ],
    ),
    (
        "ip.checksum.status",
        [
            "Result of the check of the header checksum; \"Unverified\" means that no conclusion was reached, \"Offloaded\" that the network card fills it in after the capture, which is harmless.",
            "Résultat de la vérification de la somme de contrôle de l'en-tête\u{a0}; «\u{a0}Unverified\u{a0}» signifie qu'aucune conclusion n'a été tirée, «\u{a0}Offloaded\u{a0}» que la carte réseau la remplit après la capture, ce qui est sans gravité.",
            "Resultado de la verificación de la suma de comprobación de la cabecera; «Unverified» significa que no se llegó a ninguna conclusión, «Offloaded» que la tarjeta de red la rellena después de la captura, lo cual es inofensivo.",
            "Ergebnis der Prüfung der Header-Prüfsumme; „Unverified“ bedeutet, dass kein Urteil möglich war, „Offloaded“, dass die Netzwerkkarte sie erst nach der Aufzeichnung einträgt, was harmlos ist.",
            "Результат проверки контрольной суммы заголовка; «Unverified» означает, что вывод сделать не удалось, «Offloaded» — что сетевая карта заполняет её уже после захвата, и это безобидно.",
        ],
    ),
    (
        "ip.src",
        [
            "IPv4 address the packet says it comes from; address translation (NAT) may have replaced the original one.",
            "Adresse IPv4 d'où le paquet dit provenir\u{a0}; une traduction d'adresses (NAT) a pu remplacer celle d'origine.",
            "Dirección IPv4 de la que el paquete dice venir; una traducción de direcciones (NAT) puede haber sustituido la original.",
            "IPv4-Adresse, von der das Paket nach eigener Angabe kommt; eine Adressübersetzung (NAT) kann die ursprüngliche ersetzt haben.",
            "IPv4-адрес, который пакет указывает как свой источник; исходный адрес могла заменить трансляция адресов (NAT).",
        ],
    ),
    (
        "ip.dst",
        [
            "IPv4 address the packet is sent to.",
            "Adresse IPv4 à laquelle le paquet est destiné.",
            "Dirección IPv4 a la que se envía el paquete.",
            "IPv4-Adresse, an die das Paket gesendet wird.",
            "IPv4-адрес, на который отправлен пакет.",
        ],
    ),
    (
        "ip.addr",
        [
            "Source or destination IPv4 address; handy to filter all the traffic of one machine.",
            "Adresse IPv4 source ou destination\u{a0}; pratique pour filtrer tout le trafic d'une machine.",
            "Dirección IPv4 de origen o de destino; práctica para filtrar todo el tráfico de un equipo.",
            "Quell- oder Ziel-IPv4-Adresse; praktisch, um den gesamten Verkehr eines Rechners zu filtern.",
            "IPv4-адрес источника или назначения; удобен для фильтрации всего трафика одного компьютера.",
        ],
    ),
    (
        "ip.options",
        [
            "Rarely used additions to the IPv4 header; many routers ignore or drop packets that have some.",
            "Compléments rarement utilisés de l'en-tête IPv4\u{a0}; beaucoup de routeurs ignorent ou suppriment les paquets qui en ont.",
            "Añadidos poco usados de la cabecera IPv4; muchos routers ignoran o descartan los paquetes que los llevan.",
            "Selten genutzte Zusätze zum IPv4-Header; viele Router ignorieren oder verwerfen Pakete, die welche enthalten.",
            "Редко используемые дополнения к заголовку IPv4; многие маршрутизаторы игнорируют или отбрасывают пакеты с ними.",
        ],
    ),
    (
        "ip.opt.type",
        [
            "Kind of option, for example record route or router alert.",
            "Type de l'option, par exemple l'enregistrement de route ou l'alerte aux routeurs.",
            "Tipo de opción, por ejemplo el registro de ruta o la alerta a los routers.",
            "Art der Option, zum Beispiel Record Route oder Router Alert.",
            "Тип опции, например запись маршрута или уведомление маршрутизаторов.",
        ],
    ),
    (
        "ip.opt.len",
        [
            "Length of the option in bytes, type and length included.",
            "Longueur de l'option en octets, type et longueur compris.",
            "Longitud de la opción en bytes, tipo y longitud incluidos.",
            "Länge der Option in Bytes, einschließlich Typ und Länge.",
            "Длина опции в байтах вместе с полями типа и длины.",
        ],
    ),
    (
        "ip.opt.data",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое опции, не декодировано.",
        ],
    ),
    (
        "ip.opt.ptr",
        [
            "Position in the option of the next slot to use.",
            "Position dans l'option du prochain emplacement à utiliser.",
            "Posición dentro de la opción del siguiente hueco que se usará.",
            "Position des nächsten zu benutzenden Platzes in der Option.",
            "Позиция следующей используемой ячейки внутри опции.",
        ],
    ),
    (
        "ip.opt.addr",
        [
            "Address of a router recorded on the way or to pass through.",
            "Adresse d'un routeur enregistré en chemin ou à traverser.",
            "Dirección de un router registrado en el camino o por el que hay que pasar.",
            "Adresse eines Routers, der unterwegs aufgezeichnet wurde oder durchlaufen werden soll.",
            "Адрес маршрутизатора, записанного в пути или того, через который нужно пройти.",
        ],
    ),
    (
        "ip.opt.overflow",
        [
            "Number of routers that found no room left to write their time.",
            "Nombre de routeurs qui n'ont plus trouvé de place pour noter leur heure.",
            "Número de routers que ya no encontraron sitio para anotar su hora.",
            "Anzahl der Router, die keinen Platz mehr für ihre Uhrzeit fanden.",
            "Число маршрутизаторов, которым не хватило места, чтобы записать своё время.",
        ],
    ),
    (
        "ip.opt.flag",
        [
            "Says whether times are recorded alone or with addresses.",
            "Indique si les heures sont enregistrées seules ou avec des adresses.",
            "Indica si las horas se registran solas o con direcciones.",
            "Gibt an, ob Uhrzeiten allein oder zusammen mit Adressen aufgezeichnet werden.",
            "Показывает, записывается ли только время или время вместе с адресами.",
        ],
    ),
    (
        "ip.opt.time_stamp",
        [
            "Time recorded by a router, normally in milliseconds since midnight.",
            "Heure notée par un routeur, normalement en millisecondes depuis minuit.",
            "Hora anotada por un router, normalmente en milisegundos desde medianoche.",
            "Von einem Router eingetragene Uhrzeit, normalerweise in Millisekunden seit Mitternacht.",
            "Время, записанное маршрутизатором, обычно в миллисекундах с полуночи.",
        ],
    ),
    (
        "ip.opt.ra",
        [
            "Asks routers to examine the packet; common with group management (IGMP).",
            "Demande aux routeurs d'examiner le paquet\u{a0}; courant avec la gestion des groupes (IGMP).",
            "Pide a los routers que examinen el paquete; habitual en la gestión de grupos (IGMP).",
            "Bittet Router, das Paket genauer anzusehen; üblich bei der Gruppenverwaltung (IGMP).",
            "Просит маршрутизаторы изучить пакет; обычное дело при управлении группами (IGMP).",
        ],
    ),
    // IPv6
    (
        "ipv6.version",
        [
            "Version of the IP protocol; always 6 here.",
            "Version du protocole IP\u{a0}; toujours 6 ici.",
            "Versión del protocolo IP; aquí siempre 6.",
            "Version des IP-Protokolls; hier immer 6.",
            "Версия протокола IP; здесь всегда 6.",
        ],
    ),
    (
        "ipv6.tclass",
        [
            "Traffic class and congestion bits, the IPv6 equivalent of DSCP and ECN in IPv4.",
            "Classe de trafic et bits de congestion, l'équivalent IPv6 de DSCP et ECN en IPv4.",
            "Clase de tráfico y bits de congestión, el equivalente en IPv6 de DSCP y ECN en IPv4.",
            "Verkehrsklasse und Überlastungsbits, das IPv6-Gegenstück zu DSCP und ECN bei IPv4.",
            "Класс трафика и биты перегрузки, аналог DSCP и ECN из IPv4.",
        ],
    ),
    (
        "ipv6.tclass.dscp",
        [
            "Traffic class that routers may use to favor some packets, such as voice.",
            "Classe de trafic dont les routeurs peuvent se servir pour favoriser certains paquets, comme la voix.",
            "Clase de tráfico que los routers pueden usar para favorecer ciertos paquetes, como la voz.",
            "Verkehrsklasse, mit der Router bestimmte Pakete bevorzugen können, etwa Sprache.",
            "Класс трафика, по которому маршрутизаторы могут отдавать предпочтение части пакетов, например голосу.",
        ],
    ),
    (
        "ipv6.tclass.ecn",
        [
            "Lets a router signal congestion without dropping the packet; the value 3 (CE) means congestion was met on the way.",
            "Permet à un routeur de signaler une congestion sans supprimer le paquet\u{a0}; la valeur 3 (CE) signifie qu'une congestion a été rencontrée en route.",
            "Permite a un router señalar una congestión sin descartar el paquete; el valor 3 (CE) significa que hubo congestión en el camino.",
            "Damit kann ein Router Überlastung melden, ohne das Paket zu verwerfen; der Wert 3 (CE) bedeutet, dass es unterwegs eine Überlastung gab.",
            "Позволяет маршрутизатору сообщить о перегрузке, не отбрасывая пакет; значение 3 (CE) означает, что в пути встретилась перегрузка.",
        ],
    ),
    (
        "ipv6.flow",
        [
            "Label that marks the packets of one flow, so that routers can keep them on the same path.",
            "Étiquette qui marque les paquets d'un même flux, afin que les routeurs leur fassent suivre le même chemin.",
            "Etiqueta que marca los paquetes de un mismo flujo, para que los routers puedan mantenerlos en el mismo camino.",
            "Kennung für die Pakete eines Datenflusses, damit Router sie auf demselben Weg halten können.",
            "Метка пакетов одного потока, чтобы маршрутизаторы могли вести их одним и тем же путём.",
        ],
    ),
    (
        "ipv6.plen",
        [
            "Number of bytes after the fixed 40-byte IPv6 header, extension headers included.",
            "Nombre d'octets après l'en-tête IPv6 fixe de 40 octets, en-têtes d'extension compris.",
            "Número de bytes tras la cabecera IPv6 fija de 40 bytes, cabeceras de extensión incluidas.",
            "Anzahl der Bytes nach dem festen, 40 Byte langen IPv6-Header, einschließlich Erweiterungsheadern.",
            "Число байтов после фиксированного 40-байтового заголовка IPv6, включая заголовки расширений.",
        ],
    ),
    (
        "ipv6.nxt",
        [
            "Says what follows the IPv6 header: an extension header or a protocol such as TCP (6), UDP (17) or ICMPv6 (58).",
            "Indique ce qui suit l'en-tête IPv6\u{a0}: un en-tête d'extension ou un protocole comme TCP (6), UDP (17) ou ICMPv6 (58).",
            "Indica qué sigue a la cabecera IPv6: una cabecera de extensión o un protocolo como TCP (6), UDP (17) o ICMPv6 (58).",
            "Gibt an, was auf den IPv6-Header folgt: ein Erweiterungsheader oder ein Protokoll wie TCP (6), UDP (17) oder ICMPv6 (58).",
            "Показывает, что следует за заголовком IPv6: заголовок расширения или протокол, например TCP (6), UDP (17) или ICMPv6 (58).",
        ],
    ),
    (
        "ipv6.hlim",
        [
            "Number of routers the packet may still cross; the IPv6 equivalent of the TTL.",
            "Nombre de routeurs que le paquet peut encore traverser\u{a0}; l'équivalent IPv6 du TTL.",
            "Número de routers que el paquete aún puede atravesar; el equivalente en IPv6 del TTL.",
            "Anzahl der Router, die das Paket noch durchqueren darf; das IPv6-Gegenstück zur TTL.",
            "Число маршрутизаторов, через которые пакет ещё может пройти; аналог TTL в IPv6.",
        ],
    ),
    (
        "ipv6.src",
        [
            "IPv6 address the packet says it comes from; one starting with fe80 is only valid on the local network.",
            "Adresse IPv6 d'où le paquet dit provenir\u{a0}; une adresse commençant par fe80 n'est valable que sur le réseau local.",
            "Dirección IPv6 de la que el paquete dice venir; una que empieza por fe80 solo es válida en la red local.",
            "IPv6-Adresse, von der das Paket nach eigener Angabe kommt; eine mit fe80 am Anfang gilt nur im lokalen Netz.",
            "IPv6-адрес, который пакет указывает как свой источник; адрес, начинающийся с fe80, действителен только в локальной сети.",
        ],
    ),
    (
        "ipv6.dst",
        [
            "IPv6 address the packet is sent to; one starting with ff designates a group of machines (multicast).",
            "Adresse IPv6 à laquelle le paquet est destiné\u{a0}; une adresse commençant par ff désigne un groupe de machines (multicast).",
            "Dirección IPv6 a la que se envía el paquete; una que empieza por ff designa un grupo de equipos (multicast).",
            "IPv6-Adresse, an die das Paket gesendet wird; eine mit ff am Anfang bezeichnet eine Gruppe von Rechnern (Multicast).",
            "IPv6-адрес, на который отправлен пакет; адрес, начинающийся с ff, обозначает группу компьютеров (multicast).",
        ],
    ),
    (
        "ipv6.addr",
        [
            "Source or destination IPv6 address; handy to filter all the traffic of one machine.",
            "Adresse IPv6 source ou destination\u{a0}; pratique pour filtrer tout le trafic d'une machine.",
            "Dirección IPv6 de origen o de destino; práctica para filtrar todo el tráfico de un equipo.",
            "Quell- oder Ziel-IPv6-Adresse; praktisch, um den gesamten Verkehr eines Rechners zu filtern.",
            "IPv6-адрес источника или назначения; удобен для фильтрации всего трафика одного компьютера.",
        ],
    ),
    (
        "ipv6.hopopts.nxt",
        [
            "Says what follows the hop-by-hop extension header.",
            "Indique ce qui suit l'en-tête d'extension «\u{a0}hop-by-hop\u{a0}».",
            "Indica qué sigue a la cabecera de extensión «hop-by-hop».",
            "Gibt an, was auf den Hop-by-Hop-Erweiterungsheader folgt.",
            "Показывает, что следует за заголовком расширения «hop-by-hop».",
        ],
    ),
    (
        "ipv6.hopopts.len",
        [
            "Length of the hop-by-hop extension header.",
            "Longueur de l'en-tête d'extension «\u{a0}hop-by-hop\u{a0}».",
            "Longitud de la cabecera de extensión «hop-by-hop».",
            "Länge des Hop-by-Hop-Erweiterungsheaders.",
            "Длина заголовка расширения «hop-by-hop».",
        ],
    ),
    (
        "ipv6.dstopts.nxt",
        [
            "Says what follows the destination options header.",
            "Indique ce qui suit l'en-tête d'options de destination.",
            "Indica qué sigue a la cabecera de opciones de destino.",
            "Gibt an, was auf den Header mit den Zieloptionen folgt.",
            "Показывает, что следует за заголовком опций назначения.",
        ],
    ),
    (
        "ipv6.dstopts.len",
        [
            "Length of the destination options header.",
            "Longueur de l'en-tête d'options de destination.",
            "Longitud de la cabecera de opciones de destino.",
            "Länge des Headers mit den Zieloptionen.",
            "Длина заголовка опций назначения.",
        ],
    ),
    (
        "ipv6.routing.nxt",
        [
            "Says what follows the routing header.",
            "Indique ce qui suit l'en-tête de routage.",
            "Indica qué sigue a la cabecera de enrutamiento.",
            "Gibt an, was auf den Routing-Header folgt.",
            "Показывает, что следует за заголовком маршрутизации.",
        ],
    ),
    (
        "ipv6.routing.len",
        [
            "Length of the routing header.",
            "Longueur de l'en-tête de routage.",
            "Longitud de la cabecera de enrutamiento.",
            "Länge des Routing-Headers.",
            "Длина заголовка маршрутизации.",
        ],
    ),
    (
        "ipv6.routing.type",
        [
            "Variant of the routing header, which decides how its content is read.",
            "Variante de l'en-tête de routage, qui détermine la façon de lire son contenu.",
            "Variante de la cabecera de enrutamiento, que determina cómo se lee su contenido.",
            "Variante des Routing-Headers; sie bestimmt, wie sein Inhalt gelesen wird.",
            "Вариант заголовка маршрутизации; от него зависит, как читать содержимое.",
        ],
    ),
    (
        "ipv6.routing.segleft",
        [
            "Number of listed points the packet still has to visit.",
            "Nombre de points de passage que le paquet doit encore visiter.",
            "Número de puntos de la lista que el paquete aún debe visitar.",
            "Anzahl der aufgeführten Stationen, die das Paket noch anlaufen muss.",
            "Число точек из списка, которые пакету ещё предстоит посетить.",
        ],
    ),
    (
        "ipv6.fraghdr.nxt",
        [
            "Protocol of the original packet before it was split.",
            "Protocole du paquet d'origine avant son découpage.",
            "Protocolo del paquete original antes de dividirlo.",
            "Protokoll des ursprünglichen Pakets vor der Aufteilung.",
            "Протокол исходного пакета до разбиения.",
        ],
    ),
    (
        "ipv6.fraghdr.reserved_octet",
        [
            "Reserved byte that should be 0.",
            "Octet réservé, qui devrait valoir 0.",
            "Byte reservado que debería valer 0.",
            "Reserviertes Byte, das 0 sein sollte.",
            "Зарезервированный байт, который должен быть равен 0.",
        ],
    ),
    (
        "ipv6.fraghdr.offset",
        [
            "Position of this fragment within the original packet.",
            "Position de ce fragment dans le paquet d'origine.",
            "Posición de este fragmento dentro del paquete original.",
            "Position dieses Fragments im ursprünglichen Paket.",
            "Позиция этого фрагмента в исходном пакете.",
        ],
    ),
    (
        "ipv6.fraghdr.more",
        [
            "Says that other fragments of the same packet follow.",
            "Indique que d'autres fragments du même paquet suivent.",
            "Indica que siguen otros fragmentos del mismo paquete.",
            "Gibt an, dass weitere Fragmente desselben Pakets folgen.",
            "Показывает, что дальше идут другие фрагменты того же пакета.",
        ],
    ),
    (
        "ipv6.fraghdr.ident",
        [
            "Number shared by all the fragments of one packet, used to put them back together.",
            "Numéro commun à tous les fragments d'un même paquet, utilisé pour les réassembler.",
            "Número común a todos los fragmentos de un mismo paquete, que sirve para reensamblarlos.",
            "Nummer, die alle Fragmente eines Pakets gemeinsam haben; damit werden sie wieder zusammengesetzt.",
            "Номер, общий для всех фрагментов одного пакета; по нему их собирают обратно.",
        ],
    ),
    (
        "ipv6.opt",
        [
            "One option of an IPv6 extension header.",
            "Une option d'un en-tête d'extension IPv6.",
            "Una opción de una cabecera de extensión IPv6.",
            "Eine Option eines IPv6-Erweiterungsheaders.",
            "Одна из опций заголовка расширения IPv6.",
        ],
    ),
    (
        "ipv6.opt.type",
        [
            "Kind of option; its high bits say what to do when it is unknown.",
            "Type de l'option\u{a0}; ses bits de poids fort disent quoi faire si elle est inconnue.",
            "Tipo de opción; sus bits más altos dicen qué hacer cuando es desconocida.",
            "Art der Option; ihre höchsten Bits sagen, was zu tun ist, wenn sie unbekannt ist.",
            "Тип опции; его старшие биты говорят, что делать, если она неизвестна.",
        ],
    ),
    (
        "ipv6.opt.length",
        [
            "Length of the option data in bytes.",
            "Longueur des données de l'option en octets.",
            "Longitud de los datos de la opción en bytes.",
            "Länge der Optionsdaten in Bytes.",
            "Длина данных опции в байтах.",
        ],
    ),
    (
        "ipv6.hopopts.len_oct",
        [
            "Length of the hop-by-hop extension header in bytes.",
            "Longueur de l'en-tête d'extension «\u{a0}hop-by-hop\u{a0}» en octets.",
            "Longitud de la cabecera de extensión «hop-by-hop» en bytes.",
            "Länge des Hop-by-Hop-Erweiterungsheaders in Bytes.",
            "Длина заголовка расширения «hop-by-hop» в байтах.",
        ],
    ),
    (
        "ipv6.hopopts.opt.type",
        [
            "Kind of option; its high bits say what to do when it is unknown.",
            "Type de l'option\u{a0}; ses bits de poids fort disent quoi faire si elle est inconnue.",
            "Tipo de opción; sus bits más altos dicen qué hacer cuando es desconocida.",
            "Art der Option; ihre höchsten Bits sagen, was zu tun ist, wenn sie unbekannt ist.",
            "Тип опции; его старшие биты говорят, что делать, если она неизвестна.",
        ],
    ),
    (
        "ipv6.hopopts.opt.length",
        [
            "Length of the option data in bytes.",
            "Longueur des données de l'option en octets.",
            "Longitud de los datos de la opción en bytes.",
            "Länge der Optionsdaten in Bytes.",
            "Длина данных опции в байтах.",
        ],
    ),
    (
        "ipv6.hopopts.opt.data",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое опции, не декодировано.",
        ],
    ),
    (
        "ipv6.dstopts.len_oct",
        [
            "Length of the destination options header in bytes.",
            "Longueur de l'en-tête d'options de destination en octets.",
            "Longitud de la cabecera de opciones de destino en bytes.",
            "Länge des Headers mit den Zieloptionen in Bytes.",
            "Длина заголовка опций назначения в байтах.",
        ],
    ),
    (
        "ipv6.dstopts.opt.type",
        [
            "Kind of option; its high bits say what to do when it is unknown.",
            "Type de l'option\u{a0}; ses bits de poids fort disent quoi faire si elle est inconnue.",
            "Tipo de opción; sus bits más altos dicen qué hacer cuando es desconocida.",
            "Art der Option; ihre höchsten Bits sagen, was zu tun ist, wenn sie unbekannt ist.",
            "Тип опции; его старшие биты говорят, что делать, если она неизвестна.",
        ],
    ),
    (
        "ipv6.dstopts.opt.length",
        [
            "Length of the option data in bytes.",
            "Longueur des données de l'option en octets.",
            "Longitud de los datos de la opción en bytes.",
            "Länge der Optionsdaten in Bytes.",
            "Длина данных опции в байтах.",
        ],
    ),
    (
        "ipv6.dstopts.opt.data",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое опции, не декодировано.",
        ],
    ),
    (
        "ipv6.routing.len_oct",
        [
            "Length of the routing header in bytes.",
            "Longueur de l'en-tête de routage en octets.",
            "Longitud de la cabecera de enrutamiento en bytes.",
            "Länge des Routing-Headers in Bytes.",
            "Длина заголовка маршрутизации в байтах.",
        ],
    ),
    (
        "ipv6.routing.addr",
        [
            "Address the packet must pass through.",
            "Adresse par laquelle le paquet doit passer.",
            "Dirección por la que debe pasar el paquete.",
            "Adresse, über die das Paket laufen muss.",
            "Адрес, через который должен пройти пакет.",
        ],
    ),
    (
        "ipv6.routing.data",
        [
            "Content that depends on the routing type, not decoded.",
            "Contenu qui dépend du type de routage, non décodé.",
            "Contenido que depende del tipo de enrutamiento, sin decodificar.",
            "Inhalt, der vom Routing-Typ abhängt, nicht dekodiert.",
            "Содержимое, зависящее от типа маршрутизации, не декодировано.",
        ],
    ),
    (
        "ah.next_header",
        [
            "Protocol that follows this header.",
            "Protocole qui suit cet en-tête.",
            "Protocolo que sigue a esta cabecera.",
            "Protokoll, das auf diesen Header folgt.",
            "Протокол, который следует за этим заголовком.",
        ],
    ),
    (
        "ah.hdr_len",
        [
            "Length of the authentication header in bytes.",
            "Longueur de l'en-tête d'authentification en octets.",
            "Longitud de la cabecera de autenticación en bytes.",
            "Länge des Authentifizierungsheaders in Bytes.",
            "Длина заголовка аутентификации в байтах.",
        ],
    ),
    (
        "ah.spi",
        [
            "Number that tells the receiver which security settings and key to use.",
            "Numéro qui indique au destinataire quels réglages de sécurité et quelle clé utiliser.",
            "Número que indica al destinatario qué ajustes de seguridad y qué clave usar.",
            "Nummer, die dem Empfänger sagt, welche Sicherheitseinstellungen und welchen Schlüssel er verwenden soll.",
            "Номер, по которому получатель узнаёт, какие параметры безопасности и какой ключ использовать.",
        ],
    ),
    (
        "ah.sequence",
        [
            "Counter that lets the receiver reject a packet sent twice.",
            "Compteur qui permet au destinataire de rejeter un paquet rejoué.",
            "Contador que permite al destinatario rechazar un paquete enviado dos veces.",
            "Zähler, mit dem der Empfänger ein doppelt gesendetes Paket ablehnen kann.",
            "Счётчик, который позволяет получателю отклонить пакет, отправленный дважды.",
        ],
    ),
    (
        "ah.icv",
        [
            "Proof that the packet was not changed on the way; checking it requires the key.",
            "Preuve que le paquet n'a pas été modifié en route\u{a0}; la vérifier demande la clé.",
            "Prueba de que el paquete no se modificó en el camino; para verificarla hace falta la clave.",
            "Nachweis, dass das Paket unterwegs nicht verändert wurde; zum Prüfen braucht man den Schlüssel.",
            "Доказательство того, что пакет не изменили в пути; для проверки нужен ключ.",
        ],
    ),
    // ICMP
    (
        "icmp.type",
        [
            "Kind of message, for example 8 for a ping, 0 for its reply, 3 for an undelivered packet.",
            "Type de message, par exemple 8 pour un ping, 0 pour sa réponse, 3 pour un paquet non remis.",
            "Tipo de mensaje, por ejemplo 8 para un ping, 0 para su respuesta, 3 para un paquete no entregado.",
            "Art der Nachricht, zum Beispiel 8 für einen Ping, 0 für die Antwort darauf, 3 für ein nicht zugestelltes Paket.",
            "Тип сообщения, например 8 для ping, 0 для ответа на него, 3 для недоставленного пакета.",
        ],
    ),
    (
        "icmp.code",
        [
            "Detail of the message type, for example the exact reason why a packet was not delivered.",
            "Précision sur le type de message, par exemple la raison exacte de la non-remise d'un paquet.",
            "Precisión sobre el tipo de mensaje, por ejemplo el motivo exacto por el que no se entregó un paquete.",
            "Genauere Angabe zur Art der Nachricht, zum Beispiel der genaue Grund, warum ein Paket nicht zugestellt wurde.",
            "Уточнение к типу сообщения, например точная причина, по которой пакет не доставлен.",
        ],
    ),
    (
        "icmp.checksum",
        [
            "Control value used to detect damage in the ICMP message.",
            "Somme de contrôle qui sert à détecter une altération du message ICMP.",
            "Suma de comprobación que sirve para detectar daños en el mensaje ICMP.",
            "Prüfsumme, mit der sich Schäden an der ICMP-Nachricht erkennen lassen.",
            "Контрольная сумма для обнаружения повреждений в сообщении ICMP.",
        ],
    ),
    (
        "icmp.checksum.status",
        [
            "Result of the check of the ICMP checksum; \"Unverified\" means that no conclusion was reached.",
            "Résultat de la vérification de la somme de contrôle ICMP\u{a0}; «\u{a0}Unverified\u{a0}» signifie qu'aucune conclusion n'a été tirée.",
            "Resultado de la verificación de la suma de comprobación ICMP; «Unverified» significa que no se llegó a ninguna conclusión.",
            "Ergebnis der Prüfung der ICMP-Prüfsumme; „Unverified“ bedeutet, dass kein Urteil möglich war.",
            "Результат проверки контрольной суммы ICMP; «Unverified» означает, что вывод сделать не удалось.",
        ],
    ),
    (
        "icmp.ident",
        [
            "Number that tells apart several pings running at the same time.",
            "Numéro qui distingue plusieurs pings lancés en même temps.",
            "Número que distingue varios pings en curso al mismo tiempo.",
            "Nummer, die mehrere gleichzeitig laufende Pings unterscheidet.",
            "Номер, по которому различают несколько одновременно запущенных ping.",
        ],
    ),
    (
        "icmp.seq",
        [
            "Counter that matches each ping with its reply; a missing number means an unanswered ping.",
            "Compteur qui associe chaque ping à sa réponse\u{a0}; un numéro manquant signale un ping sans réponse.",
            "Contador que asocia cada ping con su respuesta; un número que falta indica un ping sin respuesta.",
            "Zähler, der jeden Ping seiner Antwort zuordnet; eine fehlende Nummer bedeutet einen unbeantworteten Ping.",
            "Счётчик, связывающий каждый ping с ответом; пропущенный номер означает ping без ответа.",
        ],
    ),
    (
        "icmp.redir_gw",
        [
            "Address of the router that the sender advises to use instead.",
            "Adresse du routeur que l'émetteur conseille d'utiliser à la place.",
            "Dirección del router que el emisor aconseja usar en su lugar.",
            "Adresse des Routers, den der Absender stattdessen empfiehlt.",
            "Адрес маршрутизатора, который отправитель советует использовать вместо прежнего.",
        ],
    ),
    (
        "icmp.mtu",
        [
            "Largest packet size accepted by the next link; useful when large transfers hang.",
            "Plus grande taille de paquet acceptée par la liaison suivante\u{a0}; utile quand les gros transferts se bloquent.",
            "Mayor tamaño de paquete que acepta el siguiente enlace; útil cuando las transferencias grandes se quedan bloqueadas.",
            "Größte Paketgröße, die die nächste Verbindungsstrecke annimmt; nützlich, wenn große Übertragungen hängen bleiben.",
            "Наибольший размер пакета, который принимает следующий канал; полезен, когда зависают большие передачи.",
        ],
    ),
    (
        "icmp.unused",
        [
            "Unused bytes that should be 0.",
            "Octets inutilisés, qui devraient valoir 0.",
            "Bytes sin usar que deberían valer 0.",
            "Ungenutzte Bytes, die 0 sein sollten.",
            "Неиспользуемые байты, которые должны быть равны 0.",
        ],
    ),
    (
        "icmp.data",
        [
            "Data of the message; a ping carries arbitrary bytes that the reply repeats.",
            "Données du message\u{a0}; un ping transporte des octets quelconques que la réponse répète.",
            "Datos del mensaje; un ping lleva bytes cualesquiera que la respuesta repite.",
            "Daten der Nachricht; ein Ping enthält beliebige Bytes, die die Antwort wiederholt.",
            "Данные сообщения; ping несёт произвольные байты, которые повторяются в ответе.",
        ],
    ),
    (
        "icmp.reason",
        [
            "Type and code read together, in words.",
            "Type et code lus ensemble, en toutes lettres.",
            "Tipo y código leídos juntos, en palabras.",
            "Typ und Code zusammen gelesen, in Worten.",
            "Тип и код, прочитанные вместе и выраженные словами.",
        ],
    ),
    (
        "icmp.pointer",
        [
            "Position of the byte that caused the problem in the original packet.",
            "Position de l'octet qui a posé problème dans le paquet d'origine.",
            "Posición del byte que causó el problema en el paquete original.",
            "Position des Bytes im ursprünglichen Paket, das das Problem verursacht hat.",
            "Позиция байта в исходном пакете, который вызвал проблему.",
        ],
    ),
    (
        "icmp.originate_timestamp",
        [
            "Time at which the request was sent, in milliseconds since midnight.",
            "Heure d'envoi de la demande, en millisecondes depuis minuit.",
            "Hora a la que se envió la solicitud, en milisegundos desde medianoche.",
            "Uhrzeit, zu der die Anfrage gesendet wurde, in Millisekunden seit Mitternacht.",
            "Время отправки запроса в миллисекундах с полуночи.",
        ],
    ),
    (
        "icmp.receive_timestamp",
        [
            "Time at which the request arrived, in milliseconds since midnight.",
            "Heure d'arrivée de la demande, en millisecondes depuis minuit.",
            "Hora a la que llegó la solicitud, en milisegundos desde medianoche.",
            "Uhrzeit, zu der die Anfrage ankam, in Millisekunden seit Mitternacht.",
            "Время прибытия запроса в миллисекундах с полуночи.",
        ],
    ),
    (
        "icmp.transmit_timestamp",
        [
            "Time at which the reply was sent, in milliseconds since midnight.",
            "Heure d'envoi de la réponse, en millisecondes depuis minuit.",
            "Hora a la que se envió la respuesta, en milisegundos desde medianoche.",
            "Uhrzeit, zu der die Antwort gesendet wurde, in Millisekunden seit Mitternacht.",
            "Время отправки ответа в миллисекундах с полуночи.",
        ],
    ),
    (
        "icmp.orig",
        [
            "Start of the packet this message is about, as quoted by the sender.",
            "Début du paquet concerné par ce message, tel que cité par l'émetteur.",
            "Comienzo del paquete al que se refiere este mensaje, tal como lo cita el emisor.",
            "Anfang des Pakets, um das es in dieser Nachricht geht, wie vom Absender zitiert.",
            "Начало пакета, о котором говорит это сообщение, в том виде, как его привёл отправитель.",
        ],
    ),
    (
        "icmp.orig.proto",
        [
            "Protocol of the packet this message is about.",
            "Protocole du paquet concerné par ce message.",
            "Protocolo del paquete al que se refiere este mensaje.",
            "Protokoll des Pakets, um das es in dieser Nachricht geht.",
            "Протокол пакета, о котором говорит это сообщение.",
        ],
    ),
    (
        "icmp.orig.src",
        [
            "Source of the packet this message is about: normally the machine that receives the message.",
            "Source du paquet concerné par ce message\u{a0}: normalement la machine qui reçoit ce message.",
            "Origen del paquete al que se refiere este mensaje: normalmente, el equipo que recibe el mensaje.",
            "Quelle des Pakets, um das es in dieser Nachricht geht: normalerweise der Rechner, der die Nachricht empfängt.",
            "Источник пакета, о котором говорит это сообщение: обычно это компьютер, который получает сообщение.",
        ],
    ),
    (
        "icmp.orig.dst",
        [
            "Destination that the original packet was trying to reach.",
            "Destination que le paquet d'origine cherchait à joindre.",
            "Destino al que intentaba llegar el paquete original.",
            "Ziel, das das ursprüngliche Paket erreichen sollte.",
            "Адрес назначения, до которого пытался дойти исходный пакет.",
        ],
    ),
    (
        "icmp.orig.srcport",
        [
            "Source port of the original packet; it helps to find the program concerned.",
            "Port source du paquet d'origine\u{a0}; il aide à retrouver le programme concerné.",
            "Puerto de origen del paquete original; ayuda a encontrar el programa implicado.",
            "Quellport des ursprünglichen Pakets; er hilft, das betroffene Programm zu finden.",
            "Порт источника исходного пакета; помогает найти программу, о которой идёт речь.",
        ],
    ),
    (
        "icmp.orig.dstport",
        [
            "Port that the original packet was trying to reach.",
            "Port que le paquet d'origine cherchait à joindre.",
            "Puerto al que intentaba llegar el paquete original.",
            "Port, den das ursprüngliche Paket erreichen sollte.",
            "Порт, до которого пытался дойти исходный пакет.",
        ],
    ),
    // ICMPv6
    (
        "icmpv6.type",
        [
            "Kind of message, for example 128 for a ping, 129 for its reply, 135 to look up a neighbor.",
            "Type de message, par exemple 128 pour un ping, 129 pour sa réponse, 135 pour chercher un voisin.",
            "Tipo de mensaje, por ejemplo 128 para un ping, 129 para su respuesta, 135 para buscar un vecino.",
            "Art der Nachricht, zum Beispiel 128 für einen Ping, 129 für die Antwort darauf, 135 für die Suche nach einem Nachbarn.",
            "Тип сообщения, например 128 для ping, 129 для ответа на него, 135 для поиска соседа.",
        ],
    ),
    (
        "icmpv6.code",
        [
            "Detail of the message type, for example the exact reason why a packet was not delivered.",
            "Précision sur le type de message, par exemple la raison exacte de la non-remise d'un paquet.",
            "Precisión sobre el tipo de mensaje, por ejemplo el motivo exacto por el que no se entregó un paquete.",
            "Genauere Angabe zur Art der Nachricht, zum Beispiel der genaue Grund, warum ein Paket nicht zugestellt wurde.",
            "Уточнение к типу сообщения, например точная причина, по которой пакет не доставлен.",
        ],
    ),
    (
        "icmpv6.checksum",
        [
            "Control value used to detect damage in the message or in its IPv6 addresses.",
            "Somme de contrôle qui sert à détecter une altération du message ou de ses adresses IPv6.",
            "Suma de comprobación que sirve para detectar daños en el mensaje o en sus direcciones IPv6.",
            "Prüfsumme, mit der sich Schäden an der Nachricht oder ihren IPv6-Adressen erkennen lassen.",
            "Контрольная сумма для обнаружения повреждений в сообщении или в его IPv6-адресах.",
        ],
    ),
    (
        "icmpv6.checksum.status",
        [
            "Result of the check of the ICMPv6 checksum; \"Unverified\" means that no conclusion was reached.",
            "Résultat de la vérification de la somme de contrôle ICMPv6\u{a0}; «\u{a0}Unverified\u{a0}» signifie qu'aucune conclusion n'a été tirée.",
            "Resultado de la verificación de la suma de comprobación ICMPv6; «Unverified» significa que no se llegó a ninguna conclusión.",
            "Ergebnis der Prüfung der ICMPv6-Prüfsumme; „Unverified“ bedeutet, dass kein Urteil möglich war.",
            "Результат проверки контрольной суммы ICMPv6; «Unverified» означает, что вывод сделать не удалось.",
        ],
    ),
    (
        "icmpv6.echo.identifier",
        [
            "Number that tells apart several pings running at the same time.",
            "Numéro qui distingue plusieurs pings lancés en même temps.",
            "Número que distingue varios pings en curso al mismo tiempo.",
            "Nummer, die mehrere gleichzeitig laufende Pings unterscheidet.",
            "Номер, по которому различают несколько одновременно запущенных ping.",
        ],
    ),
    (
        "icmpv6.echo.sequence_number",
        [
            "Counter that matches each ping with its reply; a missing number means an unanswered ping.",
            "Compteur qui associe chaque ping à sa réponse\u{a0}; un numéro manquant signale un ping sans réponse.",
            "Contador que asocia cada ping con su respuesta; un número que falta indica un ping sin respuesta.",
            "Zähler, der jeden Ping seiner Antwort zuordnet; eine fehlende Nummer bedeutet einen unbeantworteten Ping.",
            "Счётчик, связывающий каждый ping с ответом; пропущенный номер означает ping без ответа.",
        ],
    ),
    (
        "icmpv6.mtu",
        [
            "Largest packet size accepted by the next link; the sender should use smaller packets.",
            "Plus grande taille de paquet acceptée par la liaison suivante\u{a0}; l'émetteur devrait envoyer des paquets plus petits.",
            "Mayor tamaño de paquete que acepta el siguiente enlace; el emisor debería usar paquetes más pequeños.",
            "Größte Paketgröße, die die nächste Verbindungsstrecke annimmt; der Absender sollte kleinere Pakete verwenden.",
            "Наибольший размер пакета, который принимает следующий канал; отправителю следует использовать пакеты меньшего размера.",
        ],
    ),
    (
        "icmpv6.pointer",
        [
            "Position of the byte that caused the problem in the original packet.",
            "Position de l'octet qui a posé problème dans le paquet d'origine.",
            "Posición del byte que causó el problema en el paquete original.",
            "Position des Bytes im ursprünglichen Paket, das das Problem verursacht hat.",
            "Позиция байта в исходном пакете, который вызвал проблему.",
        ],
    ),
    (
        "icmpv6.reserved",
        [
            "Reserved bytes that should be 0.",
            "Octets réservés, qui devraient valoir 0.",
            "Bytes reservados que deberían valer 0.",
            "Reservierte Bytes, die 0 sein sollten.",
            "Зарезервированные байты, которые должны быть равны 0.",
        ],
    ),
    (
        "icmpv6.data",
        [
            "Data of the message.",
            "Données du message.",
            "Datos del mensaje.",
            "Daten der Nachricht.",
            "Данные сообщения.",
        ],
    ),
    (
        "icmpv6.nd.ns.target_address",
        [
            "IPv6 address whose MAC address is being looked up.",
            "Adresse IPv6 dont on cherche l'adresse MAC.",
            "Dirección IPv6 cuya dirección MAC se busca.",
            "IPv6-Adresse, deren MAC-Adresse gesucht wird.",
            "IPv6-адрес, для которого ищут MAC-адрес.",
        ],
    ),
    (
        "icmpv6.nd.na.target_address",
        [
            "IPv6 address the neighbor declares as its own.",
            "Adresse IPv6 que le voisin déclare comme la sienne.",
            "Dirección IPv6 que el vecino declara como suya.",
            "IPv6-Adresse, die der Nachbar als seine eigene angibt.",
            "IPv6-адрес, который сосед объявляет своим.",
        ],
    ),
    (
        "icmpv6.nd.na.flag",
        [
            "Bits that qualify the announcement of a neighbor.",
            "Bits qui qualifient l'annonce d'un voisin.",
            "Bits que matizan el anuncio de un vecino.",
            "Bits, die die Ankündigung eines Nachbarn näher beschreiben.",
            "Биты, уточняющие объявление соседа.",
        ],
    ),
    (
        "icmpv6.nd.na.flag.r",
        [
            "Says that the neighbor is a router.",
            "Indique que le voisin est un routeur.",
            "Indica que el vecino es un router.",
            "Gibt an, dass der Nachbar ein Router ist.",
            "Показывает, что сосед является маршрутизатором.",
        ],
    ),
    (
        "icmpv6.nd.na.flag.s",
        [
            "Says that the announcement answers a question.",
            "Indique que l'annonce répond à une question.",
            "Indica que el anuncio responde a una pregunta.",
            "Gibt an, dass die Ankündigung eine Frage beantwortet.",
            "Показывает, что объявление отвечает на вопрос.",
        ],
    ),
    (
        "icmpv6.nd.na.flag.o",
        [
            "Asks to replace the MAC address already remembered for this neighbor.",
            "Demande de remplacer l'adresse MAC déjà mémorisée pour ce voisin.",
            "Pide sustituir la dirección MAC ya memorizada para este vecino.",
            "Bittet darum, die bereits gemerkte MAC-Adresse dieses Nachbarn zu ersetzen.",
            "Просит заменить уже запомненный MAC-адрес этого соседа.",
        ],
    ),
    (
        "icmpv6.nd.ra.cur_hop_limit",
        [
            "Hop limit the router advises to use for new packets.",
            "Limite de sauts que le routeur conseille pour les nouveaux paquets.",
            "Límite de saltos que el router aconseja para los paquetes nuevos.",
            "Hop-Limit, das der Router für neue Pakete empfiehlt.",
            "Предел числа переходов, который маршрутизатор советует для новых пакетов.",
        ],
    ),
    (
        "icmpv6.nd.ra.flag",
        [
            "Bits that say how machines should configure themselves.",
            "Bits qui indiquent comment les machines doivent se configurer.",
            "Bits que indican cómo deben configurarse los equipos.",
            "Bits, die angeben, wie sich Rechner konfigurieren sollen.",
            "Биты, указывающие, как компьютерам следует себя настраивать.",
        ],
    ),
    (
        "icmpv6.nd.ra.flag.m",
        [
            "Says that addresses are given out by a DHCPv6 server.",
            "Indique que les adresses sont distribuées par un serveur DHCPv6.",
            "Indica que un servidor DHCPv6 reparte las direcciones.",
            "Gibt an, dass ein DHCPv6-Server die Adressen vergibt.",
            "Показывает, что адреса раздаёт сервер DHCPv6.",
        ],
    ),
    (
        "icmpv6.nd.ra.flag.o",
        [
            "Says that other settings, such as DNS, are given out by a DHCPv6 server.",
            "Indique que d'autres réglages, comme le DNS, sont distribués par un serveur DHCPv6.",
            "Indica que un servidor DHCPv6 reparte otros ajustes, como el DNS.",
            "Gibt an, dass ein DHCPv6-Server weitere Einstellungen wie DNS vergibt.",
            "Показывает, что другие настройки, например DNS, раздаёт сервер DHCPv6.",
        ],
    ),
    (
        "icmpv6.nd.ra.router_lifetime",
        [
            "Number of seconds this router may be used as the default route; 0 means it must not be.",
            "Nombre de secondes pendant lesquelles ce routeur peut servir de route par défaut\u{a0}; 0 signifie qu'il ne le doit pas.",
            "Número de segundos durante los que este router puede servir de ruta predeterminada; 0 significa que no debe usarse como tal.",
            "Anzahl der Sekunden, in denen dieser Router als Standardroute dienen darf; 0 bedeutet, dass er es nicht darf.",
            "Сколько секунд этот маршрутизатор можно использовать как маршрут по умолчанию; 0 означает, что нельзя.",
        ],
    ),
    (
        "icmpv6.nd.ra.reachable_time",
        [
            "Time during which a neighbor is considered reachable after a sign of life.",
            "Durée pendant laquelle un voisin est jugé joignable après un signe de vie.",
            "Tiempo durante el que un vecino se considera accesible tras una señal de vida.",
            "Zeit, in der ein Nachbar nach einem Lebenszeichen als erreichbar gilt.",
            "Время, в течение которого сосед считается доступным после признака активности.",
        ],
    ),
    (
        "icmpv6.nd.ra.retrans_timer",
        [
            "Delay before asking a neighbor again.",
            "Délai avant de solliciter à nouveau un voisin.",
            "Espera antes de volver a preguntar a un vecino.",
            "Wartezeit, bevor ein Nachbar erneut gefragt wird.",
            "Задержка перед повторным запросом к соседу.",
        ],
    ),
    (
        "icmpv6.nd.rd.target_address",
        [
            "Better next hop that the router advises for this destination.",
            "Meilleur prochain saut que le routeur conseille pour cette destination.",
            "Mejor siguiente salto que el router aconseja para este destino.",
            "Besserer nächster Hop, den der Router für dieses Ziel empfiehlt.",
            "Более удачный следующий узел, который маршрутизатор советует для этого адреса назначения.",
        ],
    ),
    (
        "icmpv6.rd.na.destination_address",
        [
            "Destination concerned by the redirect.",
            "Destination concernée par la redirection.",
            "Destino al que se refiere la redirección.",
            "Ziel, das die Umleitung betrifft.",
            "Адрес назначения, к которому относится перенаправление.",
        ],
    ),
    (
        "icmpv6.opt",
        [
            "Additional information attached to a neighbor discovery message.",
            "Information complémentaire jointe à un message de découverte des voisins.",
            "Información adicional adjunta a un mensaje de descubrimiento de vecinos.",
            "Zusatzinformation zu einer Nachricht der Nachbarerkennung (Neighbor Discovery).",
            "Дополнительные сведения в сообщении обнаружения соседей.",
        ],
    ),
    (
        "icmpv6.opt.type",
        [
            "Kind of option, for example the sender's MAC address or a network prefix.",
            "Type de l'option, par exemple l'adresse MAC de l'émetteur ou un préfixe réseau.",
            "Tipo de opción, por ejemplo la dirección MAC del emisor o un prefijo de red.",
            "Art der Option, zum Beispiel die MAC-Adresse des Absenders oder ein Netzpräfix.",
            "Тип опции, например MAC-адрес отправителя или префикс сети.",
        ],
    ),
    (
        "icmpv6.opt.length",
        [
            "Length of the option, counted in blocks of 8 bytes.",
            "Longueur de l'option, comptée en blocs de 8 octets.",
            "Longitud de la opción, contada en bloques de 8 bytes.",
            "Länge der Option, gezählt in Blöcken zu 8 Byte.",
            "Длина опции, измеряется в блоках по 8 байт.",
        ],
    ),
    (
        "icmpv6.opt.linkaddr",
        [
            "MAC address given in the option.",
            "Adresse MAC donnée dans l'option.",
            "Dirección MAC indicada en la opción.",
            "In der Option angegebene MAC-Adresse.",
            "MAC-адрес, указанный в опции.",
        ],
    ),
    (
        "icmpv6.opt.src_linkaddr",
        [
            "MAC address of the sender of the message.",
            "Adresse MAC de l'émetteur du message.",
            "Dirección MAC del emisor del mensaje.",
            "MAC-Adresse des Absenders der Nachricht.",
            "MAC-адрес отправителя сообщения.",
        ],
    ),
    (
        "icmpv6.opt.target_linkaddr",
        [
            "MAC address of the neighbor being looked up: the answer to the question.",
            "Adresse MAC du voisin recherché\u{a0}: c'est la réponse à la question.",
            "Dirección MAC del vecino buscado: la respuesta a la pregunta.",
            "MAC-Adresse des gesuchten Nachbarn: die Antwort auf die Frage.",
            "MAC-адрес искомого соседа: это ответ на вопрос.",
        ],
    ),
    (
        "icmpv6.opt.prefix",
        [
            "Network prefix from which machines can build their own IPv6 address.",
            "Préfixe réseau à partir duquel les machines peuvent construire leur adresse IPv6.",
            "Prefijo de red a partir del cual los equipos pueden construir su propia dirección IPv6.",
            "Netzpräfix, aus dem Rechner ihre eigene IPv6-Adresse bilden können.",
            "Префикс сети, на основе которого компьютеры могут построить собственный IPv6-адрес.",
        ],
    ),
    (
        "icmpv6.opt.prefix.length",
        [
            "Number of leading bits that make up the network prefix.",
            "Nombre de bits de tête qui forment le préfixe réseau.",
            "Número de bits iniciales que forman el prefijo de red.",
            "Anzahl der führenden Bits, die das Netzpräfix bilden.",
            "Число начальных битов, образующих префикс сети.",
        ],
    ),
    (
        "icmpv6.opt.prefix.valid_lifetime",
        [
            "Number of seconds the prefix remains valid.",
            "Nombre de secondes pendant lesquelles le préfixe reste valide.",
            "Número de segundos durante los que el prefijo sigue siendo válido.",
            "Anzahl der Sekunden, die das Präfix gültig bleibt.",
            "Сколько секунд префикс остаётся действительным.",
        ],
    ),
    (
        "icmpv6.opt.prefix.preferred_lifetime",
        [
            "Number of seconds during which addresses built from the prefix should be preferred.",
            "Nombre de secondes pendant lesquelles les adresses issues du préfixe sont à privilégier.",
            "Número de segundos durante los que conviene preferir las direcciones construidas con el prefijo.",
            "Anzahl der Sekunden, in denen aus dem Präfix gebildete Adressen bevorzugt werden sollten.",
            "Сколько секунд следует отдавать предпочтение адресам, построенным из этого префикса.",
        ],
    ),
    (
        "icmpv6.opt.mtu",
        [
            "Largest packet size the router advises on this network.",
            "Plus grande taille de paquet que le routeur conseille sur ce réseau.",
            "Mayor tamaño de paquete que el router aconseja en esta red.",
            "Größte Paketgröße, die der Router in diesem Netz empfiehlt.",
            "Наибольший размер пакета, который маршрутизатор советует в этой сети.",
        ],
    ),
    (
        "icmpv6.reason",
        [
            "Type and code read together, in words.",
            "Type et code lus ensemble, en toutes lettres.",
            "Tipo y código leídos juntos, en palabras.",
            "Typ und Code zusammen gelesen, in Worten.",
            "Тип и код, прочитанные вместе и выраженные словами.",
        ],
    ),
    (
        "icmpv6.rd.na.target_address",
        [
            "Better next hop that the router advises for this destination.",
            "Meilleur prochain saut que le routeur conseille pour cette destination.",
            "Mejor siguiente salto que el router aconseja para este destino.",
            "Besserer nächster Hop, den der Router für dieses Ziel empfiehlt.",
            "Более удачный следующий узел, который маршрутизатор советует для этого адреса назначения.",
        ],
    ),
    (
        "icmpv6.opt.length_oct",
        [
            "Length of the option in bytes.",
            "Longueur de l'option en octets.",
            "Longitud de la opción en bytes.",
            "Länge der Option in Bytes.",
            "Длина опции в байтах.",
        ],
    ),
    (
        "icmpv6.opt.data",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое опции, не декодировано.",
        ],
    ),
    (
        "icmpv6.opt.prefix.flag.l",
        [
            "Says that addresses with this prefix can be reached directly, without a router.",
            "Indique que les adresses de ce préfixe sont joignables directement, sans routeur.",
            "Indica que las direcciones con este prefijo son accesibles directamente, sin router.",
            "Gibt an, dass Adressen mit diesem Präfix direkt erreichbar sind, ohne Router.",
            "Показывает, что адреса с этим префиксом доступны напрямую, без маршрутизатора.",
        ],
    ),
    (
        "icmpv6.opt.prefix.flag.a",
        [
            "Allows machines to build their own address from this prefix.",
            "Autorise les machines à construire elles-mêmes leur adresse à partir de ce préfixe.",
            "Permite a los equipos construir su propia dirección a partir de este prefijo.",
            "Erlaubt Rechnern, aus diesem Präfix ihre eigene Adresse zu bilden.",
            "Разрешает компьютерам построить собственный адрес из этого префикса.",
        ],
    ),
    (
        "icmpv6.opt.rdnss",
        [
            "DNS server the router advises to use.",
            "Serveur DNS que le routeur conseille d'utiliser.",
            "Servidor DNS que el router aconseja usar.",
            "DNS-Server, den der Router empfiehlt.",
            "DNS-сервер, который советует использовать маршрутизатор.",
        ],
    ),
    (
        "icmpv6.opt.rdnss.lifetime",
        [
            "Number of seconds the DNS server may be used.",
            "Nombre de secondes pendant lesquelles ce serveur DNS peut être utilisé.",
            "Número de segundos durante los que se puede usar el servidor DNS.",
            "Anzahl der Sekunden, in denen der DNS-Server benutzt werden darf.",
            "Сколько секунд можно использовать этот DNS-сервер.",
        ],
    ),
    (
        "icmpv6.orig",
        [
            "Start of the packet this message is about, as quoted by the sender.",
            "Début du paquet concerné par ce message, tel que cité par l'émetteur.",
            "Comienzo del paquete al que se refiere este mensaje, tal como lo cita el emisor.",
            "Anfang des Pakets, um das es in dieser Nachricht geht, wie vom Absender zitiert.",
            "Начало пакета, о котором говорит это сообщение, в том виде, как его привёл отправитель.",
        ],
    ),
    (
        "icmpv6.orig.proto",
        [
            "Protocol of the packet this message is about.",
            "Protocole du paquet concerné par ce message.",
            "Protocolo del paquete al que se refiere este mensaje.",
            "Protokoll des Pakets, um das es in dieser Nachricht geht.",
            "Протокол пакета, о котором говорит это сообщение.",
        ],
    ),
    (
        "icmpv6.orig.src",
        [
            "Source of the packet this message is about: normally the machine that receives the message.",
            "Source du paquet concerné par ce message\u{a0}: normalement la machine qui reçoit ce message.",
            "Origen del paquete al que se refiere este mensaje: normalmente, el equipo que recibe el mensaje.",
            "Quelle des Pakets, um das es in dieser Nachricht geht: normalerweise der Rechner, der die Nachricht empfängt.",
            "Источник пакета, о котором говорит это сообщение: обычно это компьютер, который получает сообщение.",
        ],
    ),
    (
        "icmpv6.orig.dst",
        [
            "Destination that the original packet was trying to reach.",
            "Destination que le paquet d'origine cherchait à joindre.",
            "Destino al que intentaba llegar el paquete original.",
            "Ziel, das das ursprüngliche Paket erreichen sollte.",
            "Адрес назначения, до которого пытался дойти исходный пакет.",
        ],
    ),
    (
        "icmpv6.orig.srcport",
        [
            "Source port of the original packet; it helps to find the program concerned.",
            "Port source du paquet d'origine\u{a0}; il aide à retrouver le programme concerné.",
            "Puerto de origen del paquete original; ayuda a encontrar el programa implicado.",
            "Quellport des ursprünglichen Pakets; er hilft, das betroffene Programm zu finden.",
            "Порт источника исходного пакета; помогает найти программу, о которой идёт речь.",
        ],
    ),
    (
        "icmpv6.orig.dstport",
        [
            "Port that the original packet was trying to reach.",
            "Port que le paquet d'origine cherchait à joindre.",
            "Puerto al que intentaba llegar el paquete original.",
            "Port, den das ursprüngliche Paket erreichen sollte.",
            "Порт, до которого пытался дойти исходный пакет.",
        ],
    ),
    // TCP
    (
        "tcp.srcport",
        [
            "Port of the program that sends; a client usually picks a high, temporary number.",
            "Port du programme émetteur\u{a0}; un client choisit en général un numéro élevé et temporaire.",
            "Puerto del programa que envía; un cliente suele elegir un número alto y temporal.",
            "Port des sendenden Programms; ein Client wählt meist eine hohe, vorübergehende Nummer.",
            "Порт программы-отправителя; клиент обычно выбирает большой временный номер.",
        ],
    ),
    (
        "tcp.dstport",
        [
            "Port of the program that receives; a well-known number such as 443 suggests the service, without proving it.",
            "Port du programme destinataire\u{a0}; un numéro connu comme 443 suggère le service, sans le prouver.",
            "Puerto del programa que recibe; un número conocido como 443 sugiere el servicio, sin demostrarlo.",
            "Port des empfangenden Programms; eine bekannte Nummer wie 443 deutet auf den Dienst hin, beweist ihn aber nicht.",
            "Порт программы-получателя; известный номер, например 443, намекает на службу, но не доказывает её.",
        ],
    ),
    (
        "tcp.port",
        [
            "Source or destination TCP port; handy to filter both directions of a service.",
            "Port TCP source ou destination\u{a0}; pratique pour filtrer les deux sens d'un service.",
            "Puerto TCP de origen o de destino; práctico para filtrar los dos sentidos de un servicio.",
            "Quell- oder Ziel-TCP-Port; praktisch, um beide Richtungen eines Dienstes zu filtern.",
            "TCP-порт источника или назначения; удобен для фильтрации обоих направлений одной службы.",
        ],
    ),
    (
        "tcp.stream",
        [
            "Number octetry gives to the connection; use it to isolate one conversation.",
            "Numéro donné par octetry à la connexion\u{a0}; il permet d'isoler une conversation.",
            "Número que octetry da a la conexión; sirve para aislar una conversación.",
            "Nummer, die octetry der Verbindung gibt; damit lässt sich eine einzelne Unterhaltung herausfiltern.",
            "Номер, который octetry присваивает соединению; помогает выделить один диалог.",
        ],
    ),
    (
        "tcp.seq",
        [
            "Position of the first data byte of this segment in the flow; gaps and repeats reveal losses and retransmissions.",
            "Position dans le flux du premier octet de données de ce segment\u{a0}; les trous et les répétitions révèlent des pertes et des retransmissions.",
            "Posición en el flujo del primer byte de datos de este segmento; los huecos y las repeticiones revelan pérdidas y retransmisiones.",
            "Position des ersten Datenbytes dieses Segments im Datenstrom; Lücken und Wiederholungen zeigen Verluste und erneute Übertragungen.",
            "Позиция первого байта данных этого сегмента в потоке; пропуски и повторы выдают потери и повторные передачи.",
        ],
    ),
    (
        "tcp.seq_raw",
        [
            "Sequence number exactly as transmitted, starting from a random value.",
            "Numéro de séquence tel que transmis, qui part d'une valeur aléatoire.",
            "Número de secuencia tal como se transmitió, que parte de un valor aleatorio.",
            "Sequenznummer genau wie übertragen; sie beginnt bei einem zufälligen Wert.",
            "Порядковый номер точно в том виде, как он передан; отсчёт идёт от случайного значения.",
        ],
    ),
    (
        "tcp.nxtseq",
        [
            "Sequence number expected in the next segment from the same sender.",
            "Numéro de séquence attendu dans le prochain segment du même émetteur.",
            "Número de secuencia esperado en el siguiente segmento del mismo emisor.",
            "Sequenznummer, die im nächsten Segment desselben Absenders erwartet wird.",
            "Порядковый номер, ожидаемый в следующем сегменте от того же отправителя.",
        ],
    ),
    (
        "tcp.ack",
        [
            "Next byte the sender expects: everything before it was received; the same value repeated often means a loss.",
            "Prochain octet attendu par l'émetteur\u{a0}: tout ce qui précède a été reçu\u{a0}; une même valeur répétée signale souvent une perte.",
            "Siguiente byte que espera el emisor: todo lo anterior se recibió; el mismo valor repetido suele indicar una pérdida.",
            "Nächstes Byte, das der Absender erwartet: Alles davor ist angekommen; wiederholt sich derselbe Wert, deutet das oft auf einen Verlust hin.",
            "Следующий байт, которого ждёт отправитель: всё до него получено; повтор одного и того же значения часто означает потерю.",
        ],
    ),
    (
        "tcp.ack_raw",
        [
            "Acknowledgment number exactly as transmitted.",
            "Numéro d'acquittement tel que transmis.",
            "Número de confirmación (ACK) tal como se transmitió.",
            "Bestätigungsnummer genau wie übertragen.",
            "Номер подтверждения точно в том виде, как он передан.",
        ],
    ),
    (
        "tcp.hdr_len",
        [
            "Size of the TCP header in bytes; more than 20 means that options are present.",
            "Taille de l'en-tête TCP en octets\u{a0}; au-delà de 20, des options sont présentes.",
            "Tamaño de la cabecera TCP en bytes; más de 20 significa que hay opciones.",
            "Größe des TCP-Headers in Bytes; mehr als 20 bedeutet, dass Optionen vorhanden sind.",
            "Размер заголовка TCP в байтах; больше 20 означает, что есть опции.",
        ],
    ),
    (
        "tcp.flags",
        [
            "Set of bits that say what the segment does: open, acknowledge, close or reset the connection.",
            "Ensemble de bits qui disent à quoi sert le segment\u{a0}: ouvrir, acquitter, fermer ou réinitialiser la connexion.",
            "Conjunto de bits que dicen qué hace el segmento: abrir, confirmar, cerrar o reiniciar la conexión.",
            "Bits, die sagen, was das Segment tut: die Verbindung öffnen, bestätigen, schließen oder zurücksetzen.",
            "Набор битов, которые говорят, что делает сегмент: открывает, подтверждает, закрывает или сбрасывает соединение.",
        ],
    ),
    (
        "tcp.flags.ae",
        [
            "Used by an extension that reports congestion more precisely (Accurate ECN).",
            "Sert à une extension qui signale plus finement la congestion (Accurate ECN).",
            "Lo usa una extensión que informa de la congestión con más precisión (Accurate ECN).",
            "Wird von einer Erweiterung benutzt, die Überlastung genauer meldet (Accurate ECN).",
            "Используется расширением, которое точнее сообщает о перегрузке (Accurate ECN).",
        ],
    ),
    (
        "tcp.flags.ns",
        [
            "Former name of the Accurate ECN bit.",
            "Ancien nom du bit Accurate ECN.",
            "Antiguo nombre del bit Accurate ECN.",
            "Früherer Name des Accurate-ECN-Bits.",
            "Прежнее название бита Accurate ECN.",
        ],
    ),
    (
        "tcp.flags.cwr",
        [
            "The sender slowed down after being told of congestion; during opening, it only announces support for ECN.",
            "L'émetteur a ralenti après avoir été prévenu d'une congestion\u{a0}; à l'ouverture, il annonce seulement la prise en charge d'ECN.",
            "El emisor redujo la velocidad tras ser avisado de una congestión; durante la apertura, solo anuncia que admite ECN.",
            "Der Absender ist nach einer Überlastungsmeldung langsamer geworden; beim Verbindungsaufbau kündigt es nur die Unterstützung von ECN an.",
            "Отправитель замедлился после сообщения о перегрузке; при открытии соединения бит лишь объявляет о поддержке ECN.",
        ],
    ),
    (
        "tcp.flags.ece",
        [
            "Tells the other side that congestion was met on the way; during opening, it only announces support for ECN.",
            "Prévient l'autre côté qu'une congestion a été rencontrée\u{a0}; à l'ouverture, il annonce seulement la prise en charge d'ECN.",
            "Avisa al otro extremo de que hubo congestión en el camino; durante la apertura, solo anuncia que se admite ECN.",
            "Teilt der Gegenseite mit, dass es unterwegs eine Überlastung gab; beim Verbindungsaufbau kündigt es nur die Unterstützung von ECN an.",
            "Сообщает другой стороне, что в пути встретилась перегрузка; при открытии соединения лишь объявляет о поддержке ECN.",
        ],
    ),
    (
        "tcp.flags.urg",
        [
            "Says that some of the data is urgent; hardly ever used today.",
            "Indique qu'une partie des données est urgente\u{a0}; presque plus utilisé aujourd'hui.",
            "Indica que parte de los datos es urgente; hoy casi no se usa.",
            "Gibt an, dass ein Teil der Daten dringend ist; heute kaum noch benutzt.",
            "Показывает, что часть данных срочная; сегодня почти не используется.",
        ],
    ),
    (
        "tcp.flags.ack",
        [
            "Says that the acknowledgment number is valid; set on nearly every segment after the first.",
            "Indique que le numéro d'acquittement est valable\u{a0}; présent sur presque tous les segments après le premier.",
            "Indica que el número de confirmación es válido; está presente en casi todos los segmentos después del primero.",
            "Gibt an, dass die Bestätigungsnummer gültig ist; nach dem ersten Segment bei fast allen gesetzt.",
            "Показывает, что номер подтверждения действителен; установлен почти во всех сегментах после первого.",
        ],
    ),
    (
        "tcp.flags.push",
        [
            "Asks the receiver to hand the data to the program without waiting for more.",
            "Demande au destinataire de remettre les données au programme sans attendre la suite.",
            "Pide al destinatario que entregue los datos al programa sin esperar más.",
            "Bittet den Empfänger, die Daten an das Programm weiterzugeben, ohne auf weitere zu warten.",
            "Просит получателя передать данные программе, не дожидаясь следующих.",
        ],
    ),
    (
        "tcp.flags.reset",
        [
            "Ends the connection at once; often a refused connection or a program that closed quickly.",
            "Met fin immédiatement à la connexion\u{a0}; souvent une connexion refusée ou un programme fermé brusquement.",
            "Termina la conexión de inmediato; a menudo es una conexión rechazada o un programa que se cerró rápidamente.",
            "Beendet die Verbindung sofort; oft eine abgelehnte Verbindung oder ein Programm, das schnell beendet wurde.",
            "Немедленно обрывает соединение; часто это отказ в соединении или быстро закрывшаяся программа.",
        ],
    ),
    (
        "tcp.flags.syn",
        [
            "Opens a connection; many of them without an answer point to an unreachable or filtered server.",
            "Ouvre une connexion\u{a0}; beaucoup de SYN sans réponse suggèrent un serveur injoignable ou filtré.",
            "Abre una conexión; muchos SYN sin respuesta apuntan a un servidor inaccesible o filtrado.",
            "Öffnet eine Verbindung; viele SYN ohne Antwort deuten auf einen nicht erreichbaren oder gefilterten Server hin.",
            "Открывает соединение; много SYN без ответа указывают на недоступный или закрытый фильтром сервер.",
        ],
    ),
    (
        "tcp.flags.fin",
        [
            "Says that the sender has no more data to send: the normal way to close.",
            "Indique que l'émetteur n'a plus de données à envoyer\u{a0}: c'est la fermeture normale.",
            "Indica que el emisor no tiene más datos que enviar: es la forma normal de cerrar.",
            "Gibt an, dass der Absender keine Daten mehr zu senden hat: So wird eine Verbindung normal geschlossen.",
            "Показывает, что отправителю больше нечего передавать: это обычный способ закрыть соединение.",
        ],
    ),
    (
        "tcp.window_size_value",
        [
            "Room left in the receive buffer of the sender, before scaling; 0 means it asks the other side to pause.",
            "Place restante dans le tampon de réception de l'émetteur, avant mise à l'échelle\u{a0}; 0 signifie qu'il demande à l'autre de patienter.",
            "Espacio libre en el búfer de recepción del emisor, antes de aplicar la escala; 0 significa que pide al otro extremo una pausa.",
            "Freier Platz im Empfangspuffer des Absenders, vor der Skalierung; 0 bedeutet, dass er die Gegenseite um eine Pause bittet.",
            "Свободное место в приёмном буфере отправителя до масштабирования; 0 означает, что он просит другую сторону подождать.",
        ],
    ),
    (
        "tcp.window_size",
        [
            "Room left in the receive buffer of the sender, after scaling; a small value slows the transfer down.",
            "Place restante dans le tampon de réception de l'émetteur, après mise à l'échelle\u{a0}; une petite valeur ralentit le transfert.",
            "Espacio libre en el búfer de recepción del emisor, después de aplicar la escala; un valor pequeño ralentiza la transferencia.",
            "Freier Platz im Empfangspuffer des Absenders, nach der Skalierung; ein kleiner Wert bremst die Übertragung.",
            "Свободное место в приёмном буфере отправителя после масштабирования; малое значение замедляет передачу.",
        ],
    ),
    (
        "tcp.window_size_scalefactor",
        [
            "Factor by which the window must be multiplied, agreed when the connection opens.",
            "Facteur par lequel il faut multiplier la fenêtre, convenu à l'ouverture de la connexion.",
            "Factor por el que hay que multiplicar la ventana, acordado al abrir la conexión.",
            "Faktor, mit dem das Fenster multipliziert werden muss; er wird beim Verbindungsaufbau vereinbart.",
            "Множитель для размера окна, согласованный при открытии соединения.",
        ],
    ),
    (
        "tcp.checksum",
        [
            "Control value used to detect damage in the segment; often provisional on packets captured on the machine that sends them, because the card fills it later.",
            "Somme de contrôle qui sert à détecter une altération du segment\u{a0}; souvent provisoire sur la machine émettrice, car la carte réseau la remplit après la capture.",
            "Suma de comprobación que sirve para detectar daños en el segmento; suele ser provisional en los paquetes capturados en el equipo que los envía, porque la tarjeta la rellena después.",
            "Prüfsumme, mit der sich Schäden am Segment erkennen lassen; oft vorläufig bei Paketen, die auf dem sendenden Rechner aufgezeichnet wurden, weil die Karte sie erst später einträgt.",
            "Контрольная сумма для обнаружения повреждений в сегменте; в пакетах, захваченных на компьютере-отправителе, она часто предварительная, потому что карта заполняет её позже.",
        ],
    ),
    (
        "tcp.checksum.status",
        [
            "Result of the check of the TCP checksum; \"Unverified\" means that no conclusion was reached, \"Offloaded\" that the network card fills it in after the capture, which is harmless.",
            "Résultat de la vérification de la somme de contrôle TCP\u{a0}; «\u{a0}Unverified\u{a0}» signifie qu'aucune conclusion n'a été tirée, «\u{a0}Offloaded\u{a0}» que la carte réseau la remplit après la capture, ce qui est sans gravité.",
            "Resultado de la verificación de la suma de comprobación TCP; «Unverified» significa que no se llegó a ninguna conclusión, «Offloaded» que la tarjeta de red la rellena después de la captura, lo cual es inofensivo.",
            "Ergebnis der Prüfung der TCP-Prüfsumme; „Unverified“ bedeutet, dass kein Urteil möglich war, „Offloaded“, dass die Netzwerkkarte sie erst nach der Aufzeichnung einträgt, was harmlos ist.",
            "Результат проверки контрольной суммы TCP; «Unverified» означает, что вывод сделать не удалось, «Offloaded» — что сетевая карта заполняет её уже после захвата, и это безобидно.",
        ],
    ),
    (
        "tcp.urgent_pointer",
        [
            "End of the urgent data; only meaningful when the URG flag is set.",
            "Fin des données urgentes\u{a0}; n'a de sens que si le drapeau URG est présent.",
            "Fin de los datos urgentes; solo tiene sentido cuando el flag URG está activado.",
            "Ende der dringenden Daten; nur von Bedeutung, wenn das URG-Flag gesetzt ist.",
            "Конец срочных данных; имеет смысл, только если установлен флаг URG.",
        ],
    ),
    (
        "tcp.options",
        [
            "Settings negotiated mostly when the connection opens, such as segment size and window scaling.",
            "Réglages négociés surtout à l'ouverture de la connexion, comme la taille des segments et l'échelle de la fenêtre.",
            "Ajustes negociados sobre todo al abrir la conexión, como el tamaño de los segmentos y la escala de la ventana.",
            "Einstellungen, die meist beim Verbindungsaufbau ausgehandelt werden, etwa Segmentgröße und Fensterskalierung.",
            "Параметры, которые согласуются в основном при открытии соединения, например размер сегмента и масштаб окна.",
        ],
    ),
    (
        "tcp.option_kind",
        [
            "Number that identifies the TCP option.",
            "Numéro qui identifie l'option TCP.",
            "Número que identifica la opción TCP.",
            "Nummer, die die TCP-Option bezeichnet.",
            "Номер, обозначающий опцию TCP.",
        ],
    ),
    (
        "tcp.option_len",
        [
            "Length of the option in bytes.",
            "Longueur de l'option en octets.",
            "Longitud de la opción en bytes.",
            "Länge der Option in Bytes.",
            "Длина опции в байтах.",
        ],
    ),
    (
        "tcp.options.nop",
        [
            "Filler that aligns the next option; it has no other effect.",
            "Remplissage qui aligne l'option suivante\u{a0}; il n'a pas d'autre effet.",
            "Relleno que alinea la opción siguiente; no tiene otro efecto.",
            "Füllbyte, das die nächste Option ausrichtet; es hat keine weitere Wirkung.",
            "Заполнение, которое выравнивает следующую опцию; другого действия у него нет.",
        ],
    ),
    (
        "tcp.options.eol",
        [
            "Marks the end of the options.",
            "Marque la fin des options.",
            "Marca el final de las opciones.",
            "Markiert das Ende der Optionen.",
            "Отмечает конец опций.",
        ],
    ),
    (
        "tcp.options.mss",
        [
            "Option announcing the largest segment its sender accepts.",
            "Option qui annonce le plus grand segment accepté par son émetteur.",
            "Opción que anuncia el segmento más grande que acepta su emisor.",
            "Option, die das größte Segment ankündigt, das ihr Absender annimmt.",
            "Опция, объявляющая наибольший сегмент, который принимает её отправитель.",
        ],
    ),
    (
        "tcp.options.mss_val",
        [
            "Largest amount of data, in bytes, that the sender accepts in one segment; often 1460 on Ethernet.",
            "Plus grande quantité de données, en octets, que l'émetteur accepte dans un segment\u{a0}; souvent 1460 sur Ethernet.",
            "Mayor cantidad de datos, en bytes, que el emisor acepta en un segmento; a menudo 1460 en Ethernet.",
            "Größte Datenmenge in Bytes, die der Absender in einem Segment annimmt; bei Ethernet oft 1460.",
            "Наибольший объём данных в байтах, который отправитель принимает в одном сегменте; в Ethernet часто 1460.",
        ],
    ),
    (
        "tcp.options.wscale",
        [
            "Option that allows receive windows larger than 64 KB, needed for fast long-distance transfers.",
            "Option qui autorise des fenêtres de réception de plus de 64 Ko, nécessaires aux transferts rapides à longue distance.",
            "Opción que permite ventanas de recepción de más de 64 KB, necesarias para transferencias rápidas a larga distancia.",
            "Option, die Empfangsfenster über 64 KB erlaubt; nötig für schnelle Übertragungen über große Entfernungen.",
            "Опция, разрешающая приёмные окна больше 64 КБ; они нужны для быстрой передачи на большие расстояния.",
        ],
    ),
    (
        "tcp.options.wscale.shift",
        [
            "Number of bits by which the window must be shifted.",
            "Nombre de bits dont il faut décaler la fenêtre.",
            "Número de bits que hay que desplazar la ventana.",
            "Anzahl der Bits, um die das Fenster verschoben werden muss.",
            "Число битов, на которое нужно сдвинуть значение окна.",
        ],
    ),
    (
        "tcp.options.wscale.multiplier",
        [
            "Factor by which the window must be multiplied.",
            "Facteur par lequel il faut multiplier la fenêtre.",
            "Factor por el que hay que multiplicar la ventana.",
            "Faktor, mit dem das Fenster multipliziert werden muss.",
            "Множитель для размера окна.",
        ],
    ),
    (
        "tcp.options.sack_perm",
        [
            "Says that selective acknowledgment is understood, so that only lost data is sent again.",
            "Indique que l'acquittement sélectif est compris, pour ne renvoyer que les données perdues.",
            "Indica que se admite la confirmación selectiva, para reenviar solo los datos perdidos.",
            "Gibt an, dass selektive Bestätigung verstanden wird, sodass nur verlorene Daten erneut gesendet werden.",
            "Показывает, что выборочное подтверждение поддерживается, чтобы повторно отправлять только потерянные данные.",
        ],
    ),
    (
        "tcp.options.sack",
        [
            "Lists data received beyond a gap; its presence shows a loss or packets out of order.",
            "Liste des données reçues au-delà d'un trou\u{a0}; sa présence montre une perte ou des paquets arrivés dans le désordre.",
            "Enumera los datos recibidos más allá de un hueco; su presencia muestra una pérdida o paquetes desordenados.",
            "Listet Daten auf, die hinter einer Lücke empfangen wurden; ihr Vorkommen zeigt einen Verlust oder Pakete in falscher Reihenfolge.",
            "Перечисляет данные, полученные после пропуска; наличие опции говорит о потере или о нарушенном порядке пакетов.",
        ],
    ),
    (
        "tcp.options.sack.count",
        [
            "Number of data blocks received beyond a gap.",
            "Nombre de blocs de données reçus au-delà d'un trou.",
            "Número de bloques de datos recibidos más allá de un hueco.",
            "Anzahl der Datenblöcke, die hinter einer Lücke empfangen wurden.",
            "Число блоков данных, полученных после пропуска.",
        ],
    ),
    (
        "tcp.options.sack_le",
        [
            "Start of a block of data already received.",
            "Début d'un bloc de données déjà reçu.",
            "Comienzo de un bloque de datos ya recibido.",
            "Anfang eines bereits empfangenen Datenblocks.",
            "Начало уже полученного блока данных.",
        ],
    ),
    (
        "tcp.options.sack_re",
        [
            "End of a block of data already received.",
            "Fin d'un bloc de données déjà reçu.",
            "Final de un bloque de datos ya recibido.",
            "Ende eines bereits empfangenen Datenblocks.",
            "Конец уже полученного блока данных.",
        ],
    ),
    (
        "tcp.options.timestamp",
        [
            "Clock values used to measure the round-trip time.",
            "Valeurs d'horloge utilisées pour mesurer le temps d'aller-retour.",
            "Valores de reloj que sirven para medir el tiempo de ida y vuelta.",
            "Uhrwerte, mit denen die Umlaufzeit gemessen wird.",
            "Значения часов, по которым измеряют время прохождения туда и обратно.",
        ],
    ),
    (
        "tcp.options.timestamp.tsval",
        [
            "Clock value of the sender; it is not the time of day.",
            "Valeur de l'horloge de l'émetteur\u{a0}; ce n'est pas une heure.",
            "Valor del reloj del emisor; no es la hora del día.",
            "Uhrwert des Absenders; es ist nicht die Uhrzeit.",
            "Значение часов отправителя; это не время суток.",
        ],
    ),
    (
        "tcp.options.timestamp.tsecr",
        [
            "Last clock value received from the other side, sent back so that it can measure the delay.",
            "Dernière valeur d'horloge reçue de l'autre côté, renvoyée pour qu'il puisse mesurer le délai.",
            "Último valor de reloj recibido del otro extremo, devuelto para que pueda medir el retardo.",
            "Letzter von der Gegenseite empfangener Uhrwert, zurückgeschickt, damit sie die Verzögerung messen kann.",
            "Последнее значение часов, полученное от другой стороны; его возвращают, чтобы она могла измерить задержку.",
        ],
    ),
    (
        "tcp.options.tfo",
        [
            "Option that allows sending data as soon as the connection opens (TCP Fast Open).",
            "Option qui permet d'envoyer des données dès l'ouverture de la connexion (TCP Fast Open).",
            "Opción que permite enviar datos desde la apertura de la conexión (TCP Fast Open).",
            "Option, die das Senden von Daten schon beim Verbindungsaufbau erlaubt (TCP Fast Open).",
            "Опция, позволяющая отправлять данные уже при открытии соединения (TCP Fast Open).",
        ],
    ),
    (
        "tcp.options.md5",
        [
            "Signature that protects the segment, used mostly between Internet routers.",
            "Signature qui protège le segment, utilisée surtout entre routeurs d'Internet.",
            "Firma que protege el segmento, usada sobre todo entre routers de Internet.",
            "Signatur, die das Segment schützt; vor allem zwischen Internet-Routern benutzt.",
            "Подпись, защищающая сегмент; используется в основном между маршрутизаторами интернета.",
        ],
    ),
    (
        "tcp.options.unknown",
        [
            "Option that octetry does not decode.",
            "Option qu'octetry ne décode pas.",
            "Opción que octetry no decodifica.",
            "Option, die octetry nicht dekodiert.",
            "Опция, которую octetry не декодирует.",
        ],
    ),
    (
        "tcp.len",
        [
            "Number of data bytes carried, computed from the lengths; 0 for a simple acknowledgment.",
            "Nombre d'octets de données transportés, calculé à partir des longueurs\u{a0}; 0 pour un simple acquittement.",
            "Número de bytes de datos transportados, calculado a partir de las longitudes; 0 para una simple confirmación.",
            "Anzahl der transportierten Datenbytes, aus den Längen berechnet; 0 bei einer einfachen Bestätigung.",
            "Число переносимых байтов данных, вычисленное по длинам; 0 для простого подтверждения.",
        ],
    ),
    (
        "tcp.payload",
        [
            "Data carried for the program, without the TCP header.",
            "Données transportées pour le programme, sans l'en-tête TCP.",
            "Datos transportados para el programa, sin la cabecera TCP.",
            "Für das Programm transportierte Daten, ohne den TCP-Header.",
            "Данные, которые переносятся для программы, без заголовка TCP.",
        ],
    ),
    (
        "tcp.option_data",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое опции, не декодировано.",
        ],
    ),
    // UDP
    (
        "udp.srcport",
        [
            "Port of the program that sends; a client usually picks a high, temporary number.",
            "Port du programme émetteur\u{a0}; un client choisit en général un numéro élevé et temporaire.",
            "Puerto del programa que envía; un cliente suele elegir un número alto y temporal.",
            "Port des sendenden Programms; ein Client wählt meist eine hohe, vorübergehende Nummer.",
            "Порт программы-отправителя; клиент обычно выбирает большой временный номер.",
        ],
    ),
    (
        "udp.dstport",
        [
            "Port of the program that receives; a well-known number such as 53 suggests the service, without proving it.",
            "Port du programme destinataire\u{a0}; un numéro connu comme 53 suggère le service, sans le prouver.",
            "Puerto del programa que recibe; un número conocido como 53 sugiere el servicio, sin demostrarlo.",
            "Port des empfangenden Programms; eine bekannte Nummer wie 53 deutet auf den Dienst hin, beweist ihn aber nicht.",
            "Порт программы-получателя; известный номер, например 53, намекает на службу, но не доказывает её.",
        ],
    ),
    (
        "udp.port",
        [
            "Source or destination UDP port; handy to filter both directions of a service.",
            "Port UDP source ou destination\u{a0}; pratique pour filtrer les deux sens d'un service.",
            "Puerto UDP de origen o de destino; práctico para filtrar los dos sentidos de un servicio.",
            "Quell- oder Ziel-UDP-Port; praktisch, um beide Richtungen eines Dienstes zu filtern.",
            "UDP-порт источника или назначения; удобен для фильтрации обоих направлений одной службы.",
        ],
    ),
    (
        "udp.stream",
        [
            "Number octetry gives to the exchange; use it to isolate one conversation.",
            "Numéro donné par octetry à l'échange\u{a0}; il permet d'isoler une conversation.",
            "Número que octetry da al intercambio; sirve para aislar una conversación.",
            "Nummer, die octetry dem Austausch gibt; damit lässt sich eine einzelne Unterhaltung herausfiltern.",
            "Номер, который octetry присваивает обмену; помогает выделить один диалог.",
        ],
    ),
    (
        "udp.length",
        [
            "Size of the datagram in bytes, including its 8-byte header.",
            "Taille du datagramme en octets, y compris son en-tête de 8 octets.",
            "Tamaño del datagrama en bytes, incluida su cabecera de 8 bytes.",
            "Größe des Datagramms in Bytes, einschließlich seines 8 Byte langen Headers.",
            "Размер датаграммы в байтах, включая её 8-байтовый заголовок.",
        ],
    ),
    (
        "udp.checksum",
        [
            "Control value used to detect damage in the datagram; 0 means that the sender did not compute it.",
            "Somme de contrôle qui sert à détecter une altération du datagramme\u{a0}; 0 signifie que l'émetteur ne l'a pas calculée.",
            "Suma de comprobación que sirve para detectar daños en el datagrama; 0 significa que el emisor no la calculó.",
            "Prüfsumme, mit der sich Schäden am Datagramm erkennen lassen; 0 bedeutet, dass der Absender sie nicht berechnet hat.",
            "Контрольная сумма для обнаружения повреждений в датаграмме; 0 означает, что отправитель её не вычислял.",
        ],
    ),
    (
        "udp.checksum.status",
        [
            "Result of the check of the UDP checksum; \"Unverified\" means that no conclusion was reached, \"Offloaded\" that the network card fills it in after the capture, which is harmless.",
            "Résultat de la vérification de la somme de contrôle UDP\u{a0}; «\u{a0}Unverified\u{a0}» signifie qu'aucune conclusion n'a été tirée, «\u{a0}Offloaded\u{a0}» que la carte réseau la remplit après la capture, ce qui est sans gravité.",
            "Resultado de la verificación de la suma de comprobación UDP; «Unverified» significa que no se llegó a ninguna conclusión, «Offloaded» que la tarjeta de red la rellena después de la captura, lo cual es inofensivo.",
            "Ergebnis der Prüfung der UDP-Prüfsumme; „Unverified“ bedeutet, dass kein Urteil möglich war, „Offloaded“, dass die Netzwerkkarte sie erst nach der Aufzeichnung einträgt, was harmlos ist.",
            "Результат проверки контрольной суммы UDP; «Unverified» означает, что вывод сделать не удалось, «Offloaded» — что сетевая карта заполняет её уже после захвата, и это безобидно.",
        ],
    ),
    (
        "udp.payload",
        [
            "Data carried for the program, without the UDP header.",
            "Données transportées pour le programme, sans l'en-tête UDP.",
            "Datos transportados para el programa, sin la cabecera UDP.",
            "Für das Programm transportierte Daten, ohne den UDP-Header.",
            "Данные, которые переносятся для программы, без заголовка UDP.",
        ],
    ),
];
