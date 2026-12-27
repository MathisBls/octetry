//! What a problem means, its usual harmless cause and what to check.

use crate::{Lang, Transport, port_name, russian, say};
use octetry_core::{DiagnosticKind, Route, Severity};

/// Short title of a problem: its own text in English, translated in the other languages.
pub fn diagnostic_title(kind: &DiagnosticKind, lang: Lang) -> String {
    let english = kind.to_string();
    match *kind {
        DiagnosticKind::CaptureTruncated { needed, available } => say!(
            lang,
            "{english}",
            "coupé par la capture\u{a0}: {needed} octets nécessaires, {available} capturés",
            "cortado por la captura: {needed} bytes necesarios, {available} capturados",
            "bei der Aufzeichnung gekürzt: {needed} Byte nötig, {available} aufgezeichnet",
            "обрезан при захвате (нужно байт: {needed}, захвачено: {available})"
        ),
        DiagnosticKind::ContinuesInFragment { needed, available } => say!(
            lang,
            "{english}",
            "suite dans un autre fragment\u{a0}: {needed} octets nécessaires, {available} ici",
            "continúa en otro fragmento: {needed} bytes necesarios, {available} aquí",
            "geht in einem anderen Fragment weiter: {needed} Byte nötig, {available} hier",
            "продолжение в другом фрагменте (нужно байт: {needed}, здесь: {available})"
        ),
        DiagnosticKind::ContinuesInStream { needed, available } => say!(
            lang,
            "{english}",
            "suite plus loin dans le flux\u{a0}: {needed} octets nécessaires, {available} ici",
            "continúa más adelante en el flujo: {needed} bytes necesarios, {available} aquí",
            "geht später im Datenstrom weiter: {needed} Byte nötig, {available} hier",
            "продолжение дальше в потоке (нужно байт: {needed}, здесь: {available})"
        ),
        DiagnosticKind::UnexpectedEnd { needed, available } => say!(
            lang,
            "{english}",
            "le paquet se termine trop tôt\u{a0}: {needed} octets nécessaires, {available} restants",
            "el paquete termina demasiado pronto: {needed} bytes necesarios, {available} restantes",
            "Paket endet zu früh: {needed} Byte nötig, {available} übrig",
            "пакет заканчивается слишком рано (нужно байт: {needed}, осталось: {available})"
        ),
        DiagnosticKind::InvalidLength { declared, min, max } => say!(
            lang,
            "{english}",
            "longueur {declared} invalide, attendu\u{a0}: de {min} à {max}",
            "longitud {declared} no válida, se esperaba de {min} a {max}",
            "ungültige Länge {declared}, erwartet: {min} bis {max}",
            "недопустимая длина {declared}, ожидалось от {min} до {max}"
        ),
        DiagnosticKind::LengthOutOfRange { what, declared, min, max } => {
            let what = translated(what, lang);
            let bytes = russian(declared.into(), "байт", "байта", "байт");
            // Same cases as the English text.
            if min == max {
                say!(
                    lang,
                    "{english}",
                    "{what}\u{a0}: {declared} octets, attendu\u{a0}: {min}",
                    "{what}: {declared} bytes, se esperaba {min}",
                    "{what}: {declared} Byte, erwartet: {min}",
                    "{what}: {declared} {bytes}, ожидалось {min}"
                )
            } else if declared < min {
                say!(
                    lang,
                    "{english}",
                    "{what}\u{a0}: {declared} octets, attendu\u{a0}: au moins {min}",
                    "{what}: {declared} bytes, se esperaba al menos {min}",
                    "{what}: {declared} Byte, erwartet: mindestens {min}",
                    "{what}: {declared} {bytes}, ожидалось не менее {min}"
                )
            } else {
                say!(
                    lang,
                    "{english}",
                    "{what}\u{a0}: {declared} octets, disponible\u{a0}: {max} seulement",
                    "{what}: {declared} bytes, disponible: solo {max}",
                    "{what}: {declared} Byte, verfügbar: nur {max}",
                    "{what}: {declared} {bytes}, доступно только {max}"
                )
            }
        }
        DiagnosticKind::InvalidVersion { found } => say!(
            lang,
            "{english}",
            "version {found} invalide",
            "versión {found} no válida",
            "ungültige Version {found}",
            "недопустимая версия {found}"
        ),
        DiagnosticKind::MalformedField => say!(
            lang,
            "{english}",
            "champ mal formé",
            "campo mal formado",
            "fehlerhaftes Feld",
            "некорректное поле"
        ),
        DiagnosticKind::InvalidChecksum { found, computed } => say!(
            lang,
            "{english}",
            "somme de contrôle 0x{found:04x}, attendu\u{a0}: 0x{computed:04x}",
            "suma de comprobación 0x{found:04x}, se esperaba 0x{computed:04x}",
            "Prüfsumme 0x{found:04x}, erwartet: 0x{computed:04x}",
            "контрольная сумма 0x{found:04x}, ожидалось 0x{computed:04x}"
        ),
        DiagnosticKind::UnsupportedProtocol(route) => {
            // Left empty in English, where the whole text comes from `kind`.
            let what = match route {
                Route::LinkType(value) => say!(
                    lang,
                    "",
                    "type de liaison {value}",
                    "tipo de enlace {value}",
                    "Link-Typ {value}",
                    "тип канала {value}"
                ),
                Route::EtherType(value) => format!("EtherType 0x{value:04x}"),
                Route::LlcService(value) => say!(
                    lang,
                    "",
                    "service LLC 0x{value:02x}",
                    "servicio LLC 0x{value:02x}",
                    "LLC-Dienst 0x{value:02x}",
                    "служба LLC 0x{value:02x}"
                ),
                Route::IpProtocol(value) => say!(
                    lang,
                    "",
                    "protocole IP {value}",
                    "protocolo IP {value}",
                    "IP-Protokoll {value}",
                    "протокол IP {value}"
                ),
                Route::TcpPort(value) => port_title("TCP", value, lang),
                Route::UdpPort(value) => port_title("UDP", value, lang),
                _ => return english,
            };
            say!(
                lang,
                "{english}",
                "{what} non pris en charge",
                "{what} no admitido",
                "{what} nicht unterstützt",
                "{what} не поддерживается"
            )
        }
        DiagnosticKind::ResourceLimit => say!(
            lang,
            "{english}",
            "limite de ressources atteinte",
            "límite de recursos alcanzado",
            "Ressourcengrenze erreicht",
            "достигнут предел ресурсов"
        ),
        DiagnosticKind::Malformed(text) | DiagnosticKind::Anomaly(text) => {
            translated(text, lang).to_owned()
        }
        // `DiagnosticKind` may grow; its own text still says what happened.
        _ => english,
    }
}

fn port_title(protocol: &str, value: u16, lang: Lang) -> String {
    say!(
        lang,
        "",
        "port {protocol} {value}",
        "puerto {protocol} {value}",
        "{protocol}-Port {value}",
        "порт {protocol} {value}"
    )
}

/// What the problem means, its likely benign cause and what to check.
pub fn diagnostic_help(kind: &DiagnosticKind, lang: Lang) -> String {
    match *kind {
        DiagnosticKind::CaptureTruncated { needed, available } => say!(
            lang,
            "The capture did not keep the whole packet: {needed} bytes were needed here and {available} remain. The packet itself was probably fine; the capture tool was most likely set to keep only the start of each one. Capture again with a larger size limit (snaplen) to see the rest.",
            "La capture n'a pas conservé tout le paquet\u{a0}: il fallait {needed} octets ici et il en reste {available}. Le paquet lui-même était sans doute correct\u{a0}; l'outil de capture était probablement réglé pour ne garder que le début de chacun. Refaites la capture avec une limite de taille (snaplen) plus grande pour voir la suite.",
            "La captura no guardó el paquete completo: aquí hacían falta {needed} bytes y quedan {available}. Probablemente el paquete en sí era correcto; lo más seguro es que la herramienta de captura estuviera configurada para guardar solo el principio de cada uno. Vuelve a capturar con un límite de tamaño (snaplen) mayor para ver el resto.",
            "Die Aufzeichnung enthält nicht das ganze Paket: Hier wurden {needed} Byte gebraucht, {available} sind noch da. Das Paket selbst war vermutlich in Ordnung; wahrscheinlich war das Aufzeichnungsprogramm so eingestellt, dass es nur den Anfang jedes Pakets behält. Wiederhole sie mit einer höheren Größengrenze (snaplen), um den Rest zu sehen.",
            "При захвате сохранился не весь пакет (нужно байт: {needed}, осталось: {available}). Сам пакет, скорее всего, был в порядке: вероятно, программа захвата настроена сохранять только начало каждого пакета. Чтобы увидеть остальное, повтори захват с большим ограничением размера (snaplen)."
        ),
        DiagnosticKind::ContinuesInFragment { needed, available } => say!(
            lang,
            "The packet was split on its way and the rest is in another fragment: {needed} bytes were needed here and this one holds {available}. This is normal for large packets. Look for the next fragments, which have the same source, destination and identification.",
            "Le paquet a été découpé en route et la suite se trouve dans un autre fragment\u{a0}: il fallait {needed} octets ici et celui-ci en contient {available}. C'est normal pour les gros paquets. Cherche les fragments suivants, qui ont la même source, la même destination et la même identification.",
            "El paquete se dividió por el camino y el resto está en otro fragmento: aquí hacían falta {needed} bytes y este contiene {available}. Es normal en los paquetes grandes. Busca los fragmentos siguientes, que tienen el mismo origen, el mismo destino y la misma identificación.",
            "Das Paket wurde unterwegs zerlegt, der Rest steckt in einem anderen Fragment: Hier wurden {needed} Byte gebraucht, dieses enthält {available}. Bei großen Paketen ist das normal. Suche die nächsten Fragmente: Sie haben dieselbe Quelle, dasselbe Ziel und dieselbe Identifikation.",
            "Пакет был разделён в пути, и продолжение находится в другом фрагменте (нужно байт: {needed}, в этом фрагменте: {available}). Для больших пакетов это нормально. Ищи следующие фрагменты: у них те же отправитель, получатель и идентификатор."
        ),
        DiagnosticKind::UnexpectedEnd { needed, available } => say!(
            lang,
            "The packet stops before the end of what it announces: {needed} bytes were needed and {available} remain. Another protocol using the same port or number is a common cause, as is a faulty program. Check that the protocol shown is really the one in use.",
            "Le paquet s'arrête avant la fin de ce qu'il annonce\u{a0}: il fallait {needed} octets et il en reste {available}. La cause est souvent un autre protocole qui utilise le même port ou le même numéro, ou un programme défectueux. Vérifie que le protocole affiché est bien celui utilisé.",
            "El paquete termina antes de lo que anuncia: hacían falta {needed} bytes y quedan {available}. Suele deberse a otro protocolo que usa el mismo puerto o número, o a un programa defectuoso. Comprueba que el protocolo mostrado sea realmente el que se usa.",
            "Das Paket endet früher, als es ankündigt: {needed} Byte wurden gebraucht, {available} sind noch da. Häufig nutzt ein anderes Protokoll denselben Port oder dieselbe Nummer, oder ein Programm ist fehlerhaft. Prüfe, ob das angezeigte Protokoll wirklich das verwendete ist.",
            "Пакет заканчивается раньше, чем в нём объявлено (нужно байт: {needed}, осталось: {available}). Частая причина — другой протокол на том же порту или с тем же номером либо ошибка в программе. Проверь, действительно ли используется показанный протокол."
        ),
        DiagnosticKind::InvalidLength { declared, min, max } => {
            invalid_length("", declared, min, max, lang)
        }
        DiagnosticKind::InvalidVersion { found } => say!(
            lang,
            "The version number read is {found}, which is not the one this protocol uses. The data is probably not this protocol, or some bytes were damaged. Check the type announced by the layer above.",
            "Le numéro de version lu est {found}, ce qui n'est pas celui de ce protocole. Les données ne sont probablement pas de ce protocole, ou des octets ont été altérés. Vérifie le type annoncé par la couche précédente.",
            "El número de versión leído es {found}, que no es el de este protocolo. Probablemente los datos no son de este protocolo, o algunos bytes se dañaron. Comprueba el tipo que anuncia la capa anterior.",
            "Die gelesene Versionsnummer ist {found}, dieses Protokoll verwendet aber eine andere. Wahrscheinlich gehören die Daten nicht zu diesem Protokoll, oder einige Bytes wurden beschädigt. Prüfe den Typ, den die vorherige Schicht angibt.",
            "Прочитан номер версии {found}, а у этого протокола он другой. Вероятно, данные относятся не к этому протоколу или часть байтов повреждена. Проверь тип, указанный предыдущим уровнем."
        ),
        DiagnosticKind::MalformedField => say!(
            lang,
            "A field holds a value that the specification forbids. Another protocol on the same port, or a program that does not follow the standard, is the usual cause. Compare with other packets of the same exchange to see whether it happens every time.",
            "Un champ contient une valeur interdite par la spécification. La cause est en général un autre protocole sur le même port, ou un programme qui ne respecte pas la norme. Compare avec d'autres paquets du même échange pour voir si cela se répète.",
            "Un campo contiene un valor que la especificación prohíbe. La causa suele ser otro protocolo en el mismo puerto o un programa que no sigue el estándar. Compara con otros paquetes del mismo intercambio para ver si ocurre siempre.",
            "Ein Feld enthält einen Wert, den die Spezifikation verbietet. Meist liegt es an einem anderen Protokoll auf demselben Port oder an einem Programm, das sich nicht an den Standard hält. Vergleiche mit anderen Paketen desselben Austauschs, um zu sehen, ob es jedes Mal vorkommt.",
            "Поле содержит значение, запрещённое спецификацией. Обычная причина — другой протокол на том же порту или программа, которая не соблюдает стандарт. Сравни с другими пакетами того же обмена, чтобы понять, повторяется ли это каждый раз."
        ),
        DiagnosticKind::InvalidChecksum { found, computed } => say!(
            lang,
            "The checksum in the packet (0x{found:04x}) differs from the one computed (0x{computed:04x}). Checksums left to the network card (checksum offload) are normally recognized and not reported here, so bytes were probably changed on the way. If it happens often, check the cable, the Wi-Fi or the network card.",
            "La somme de contrôle du paquet (0x{found:04x}) diffère de celle calculée (0x{computed:04x}). Les sommes de contrôle laissées à la carte réseau (checksum offload) sont normalement reconnues et non signalées ici, donc des octets ont sans doute été modifiés en route. Si cela se répète, vérifie le câble, le Wi-Fi ou la carte réseau.",
            "La suma de comprobación del paquete (0x{found:04x}) no coincide con la calculada (0x{computed:04x}). Las sumas que se dejan a la tarjeta de red (checksum offload) normalmente se reconocen y no se señalan aquí, así que es probable que algunos bytes cambiaran por el camino. Si ocurre a menudo, revisa el cable, el Wi-Fi o la tarjeta de red.",
            "Die Prüfsumme im Paket (0x{found:04x}) weicht von der berechneten (0x{computed:04x}) ab. Prüfsummen, die der Netzwerkkarte überlassen werden (checksum offload), werden normalerweise erkannt und hier nicht gemeldet; wahrscheinlich wurden also unterwegs Bytes verändert. Wenn das oft vorkommt, prüfe das Kabel, das WLAN oder die Netzwerkkarte.",
            "Контрольная сумма в пакете (0x{found:04x}) отличается от вычисленной (0x{computed:04x}). Суммы, расчёт которых оставлен сетевой карте (checksum offload), обычно распознаются и здесь не отмечаются, поэтому байты, вероятно, изменились в пути. Если это повторяется часто, проверь кабель, Wi-Fi или сетевую карту."
        ),
        DiagnosticKind::UnsupportedProtocol(route) => unsupported(route, lang),
        DiagnosticKind::ResourceLimit => say!(
            lang,
            "octetry stopped here because the packet reached a limit that protects it from excessive work. An unusually complex packet can be enough. The part already shown is reliable; the limits can be raised if you need the rest.",
            "octetry s'est arrêté ici car le paquet a atteint une limite qui le protège d'un travail excessif. Un paquet inhabituellement complexe peut suffire. La partie déjà affichée est fiable\u{a0}; les limites peuvent être relevées si tu as besoin de la suite.",
            "octetry se detuvo aquí porque el paquete alcanzó un límite que lo protege de un trabajo excesivo. Puede bastar con un paquete inusualmente complejo. La parte ya mostrada es fiable; los límites se pueden aumentar si necesitas el resto.",
            "octetry hat hier angehalten, weil das Paket eine Grenze erreicht hat, die vor übermäßigem Aufwand schützt. Dafür kann schon ein ungewöhnlich komplexes Paket genügen. Der bereits angezeigte Teil ist zuverlässig; die Grenzen lassen sich erhöhen, wenn du den Rest brauchst.",
            "octetry остановился здесь: пакет достиг предела, который защищает от чрезмерной работы. Для этого может хватить и необычно сложного пакета. Уже показанная часть достоверна; если нужно остальное, пределы можно увеличить."
        ),
        DiagnosticKind::Anomaly(text) => anomaly(text, lang),
        DiagnosticKind::ContinuesInStream { needed, available } => say!(
            lang,
            "The message is longer than this packet: {needed} bytes were needed here and {available} are present. This is normal, since TCP cuts long messages into several segments. Look at the next packets of the same connection for the rest.",
            "Le message est plus long que ce paquet\u{a0}: il fallait {needed} octets ici et {available} sont présents. C'est normal, car TCP découpe les longs messages en plusieurs segments. Regarde les paquets suivants de la même connexion pour voir la suite.",
            "El mensaje es más largo que este paquete: aquí hacían falta {needed} bytes y hay {available}. Es normal, porque TCP corta los mensajes largos en varios segmentos. Mira los paquetes siguientes de la misma conexión para ver el resto.",
            "Die Nachricht ist länger als dieses Paket: Hier wurden {needed} Byte gebraucht, {available} sind vorhanden. Das ist normal, denn TCP teilt lange Nachrichten in mehrere Segmente auf. Der Rest steht in den nächsten Paketen derselben Verbindung.",
            "Сообщение длиннее этого пакета (нужно байт: {needed}, здесь есть: {available}). Это нормально: TCP делит длинные сообщения на несколько сегментов. Продолжение ищи в следующих пакетах того же соединения."
        ),
        DiagnosticKind::Malformed(text) => {
            let text = translated(text, lang);
            say!(
                lang,
                "The packet does not follow the specification: {text}. A program that does not respect the standard, or another protocol in the same place, is the usual cause. Compare with other packets of the same exchange to see whether it happens every time.",
                "Le paquet ne respecte pas la spécification\u{a0}: {text}. La cause est en général un programme qui ne respecte pas la norme, ou un autre protocole au même endroit. Compare avec d'autres paquets du même échange pour voir si cela se répète.",
                "El paquete no sigue la especificación: {text}. La causa suele ser un programa que no respeta el estándar u otro protocolo en el mismo lugar. Compara con otros paquetes del mismo intercambio para ver si ocurre siempre.",
                "Das Paket hält sich nicht an die Spezifikation: {text}. Meist liegt es an einem Programm, das den Standard nicht einhält, oder an einem anderen Protokoll an derselben Stelle. Vergleiche mit anderen Paketen desselben Austauschs, um zu sehen, ob es jedes Mal vorkommt.",
                "Пакет не соответствует спецификации: {text}. Обычная причина — программа, которая не соблюдает стандарт, или другой протокол на том же месте. Сравни с другими пакетами того же обмена, чтобы понять, повторяется ли это каждый раз."
            )
        }
        DiagnosticKind::LengthOutOfRange { what, declared, min, max } => {
            let what = translated(what, lang);
            invalid_length(&format!(" ({what})"), declared, min, max, lang)
        }
        // `DiagnosticKind` may grow; its own text still says what happened.
        _ if kind.severity() == Severity::Note => say!(
            lang,
            "This is information, not a fault of the packet: {kind}.",
            "C'est une information, le paquet n'est pas en cause\u{a0}: {kind}.",
            "Es solo información, el paquete no tiene ningún fallo: {kind}.",
            "Das ist nur ein Hinweis, kein Fehler des Pakets: {kind}.",
            "Это просто сведения, пакет ни при чём: {kind}."
        ),
        _ => say!(
            lang,
            "octetry noticed a problem: {kind}. Compare with other packets of the same exchange to see whether it happens every time.",
            "octetry a remarqué un problème\u{a0}: {kind}. Compare avec d'autres paquets du même échange pour voir si cela se répète.",
            "octetry detectó un problema: {kind}. Compara con otros paquetes del mismo intercambio para ver si ocurre siempre.",
            "octetry hat ein Problem bemerkt: {kind}. Vergleiche mit anderen Paketen desselben Austauschs, um zu sehen, ob es jedes Mal vorkommt.",
            "octetry заметил проблему: {kind}. Сравни с другими пакетами того же обмена, чтобы понять, повторяется ли это каждый раз."
        ),
    }
}

fn invalid_length(what: &str, declared: u32, min: u32, max: u32, lang: Lang) -> String {
    let bytes = russian(declared.into(), "байт", "байта", "байт");
    let start = if min == max {
        say!(
            lang,
            "The packet announces a length of {declared} bytes{what}, but only {min} is possible here.",
            "Le paquet annonce une longueur de {declared} octets{what}, alors que seule la valeur {min} est possible ici.",
            "El paquete anuncia una longitud de {declared} bytes{what}, pero aquí solo es posible {min}.",
            "Das Paket gibt eine Länge von {declared} Byte an{what}, hier ist aber nur {min} möglich.",
            "Пакет объявляет длину {declared} {bytes}{what}, но здесь возможно только значение {min}."
        )
    } else if min < max {
        say!(
            lang,
            "The packet announces a length of {declared} bytes{what}, but only {min} to {max} is possible here.",
            "Le paquet annonce une longueur de {declared} octets{what}, alors que seules les valeurs de {min} à {max} sont possibles ici.",
            "El paquete anuncia una longitud de {declared} bytes{what}, pero aquí solo es posible de {min} a {max}.",
            "Das Paket gibt eine Länge von {declared} Byte an{what}, hier ist aber nur {min} bis {max} möglich.",
            "Пакет объявляет длину {declared} {bytes}{what}, но здесь возможны только значения от {min} до {max}."
        )
    } else {
        say!(
            lang,
            "The packet announces a length of {declared} bytes{what}, which does not fit the space available.",
            "Le paquet annonce une longueur de {declared} octets{what}, incompatible avec la place disponible.",
            "El paquete anuncia una longitud de {declared} bytes{what}, que no encaja en el espacio disponible.",
            "Das Paket gibt eine Länge von {declared} Byte an{what}, die nicht zum verfügbaren Platz passt.",
            "Пакет объявляет длину {declared} {bytes}{what}, которая не соответствует доступному месту."
        )
    };
    let advice = lang.pick([
        "A capture tool that cut the packet without saying so, another protocol on the same port or a faulty program can cause it. Check whether other packets from the same sender have the problem.",
        "Un outil de capture qui a coupé le paquet sans le signaler, un autre protocole sur le même port ou un programme défectueux peuvent en être la cause. Vérifie si d'autres paquets du même émetteur ont ce problème.",
        "Puede deberse a una herramienta de captura que cortó el paquete sin indicarlo, a otro protocolo en el mismo puerto o a un programa defectuoso. Comprueba si otros paquetes del mismo emisor tienen el problema.",
        "Ursache kann ein Aufzeichnungsprogramm sein, das das Paket ohne Hinweis gekürzt hat, ein anderes Protokoll auf demselben Port oder ein fehlerhaftes Programm. Prüfe, ob andere Pakete desselben Absenders das Problem auch haben.",
        "Причиной может быть программа захвата, которая обрезала пакет и не сообщила об этом, другой протокол на том же порту или ошибка в программе. Проверь, есть ли эта проблема у других пакетов того же отправителя.",
    ]);
    format!("{start} {advice}")
}

fn unsupported(route: Route, lang: Lang) -> String {
    let what = match route {
        Route::LinkType(value) => say!(
            lang,
            "link type {value}",
            "le type de liaison {value}",
            "el tipo de enlace {value}",
            "den Link-Typ {value}",
            "тип канала {value}"
        ),
        Route::EtherType(value) => {
            say!(
                lang,
                "EtherType 0x{value:04x}",
                "l'EtherType 0x{value:04x}",
                "el EtherType 0x{value:04x}",
                "den EtherType 0x{value:04x}",
                "EtherType 0x{value:04x}"
            )
        }
        Route::LlcService(value) => say!(
            lang,
            "LLC service 0x{value:02x}",
            "le service LLC 0x{value:02x}",
            "el servicio LLC 0x{value:02x}",
            "den LLC-Dienst 0x{value:02x}",
            "службу LLC 0x{value:02x}"
        ),
        Route::IpProtocol(value) => {
            say!(
                lang,
                "IP protocol number {value}",
                "le protocole IP numéro {value}",
                "el protocolo IP número {value}",
                "die IP-Protokollnummer {value}",
                "протокол IP с номером {value}"
            )
        }
        Route::TcpPort(value) => port(Transport::Tcp, value, lang),
        Route::UdpPort(value) => port(Transport::Udp, value, lang),
        _ => say!(
            lang,
            "this protocol",
            "ce protocole",
            "este protocolo",
            "dieses Protokoll",
            "этот протокол"
        ),
    };
    say!(
        lang,
        "octetry does not decode {what} yet, so what follows is shown as raw bytes. The packet is not at fault. Look up this number in the IANA or tcpdump registries to find out what it carries.",
        "octetry ne décode pas encore {what}, donc la suite est affichée en octets bruts. Le paquet n'est pas en cause. Cherche ce numéro dans les registres de l'IANA ou de tcpdump pour savoir ce qu'il transporte.",
        "octetry todavía no decodifica {what}, así que lo que sigue se muestra como bytes sin interpretar. El paquete no tiene ningún fallo. Busca este número en los registros de la IANA o de tcpdump para saber qué transporta.",
        "octetry dekodiert {what} noch nicht, deshalb wird der Rest als rohe Bytes angezeigt. Das Paket ist nicht schuld. Suche diese Nummer in den Verzeichnissen der IANA oder von tcpdump, um herauszufinden, was es transportiert.",
        "octetry пока не разбирает {what}, поэтому дальше показаны необработанные байты. Пакет ни при чём. Найди этот номер в реестрах IANA или tcpdump, чтобы узнать, что он переносит."
    )
}

fn port(transport: Transport, value: u16, lang: Lang) -> String {
    let protocol = match transport {
        Transport::Tcp => "TCP",
        Transport::Udp => "UDP",
    };
    let service = port_name(transport, value).map(|s| format!(" ({s})")).unwrap_or_default();
    say!(
        lang,
        "{protocol} port {value}{service}",
        "le port {protocol} {value}{service}",
        "el puerto {protocol} {value}{service}",
        "den {protocol}-Port {value}{service}",
        "порт {protocol} {value}{service}"
    )
}

/// Dissectors describe anomalies in English. The most common ones get their own text.
fn anomaly(text: &'static str, lang: Lang) -> String {
    match text {
        "total length is zero, using the frame length" => say!(
            lang,
            "The IP packet announces a length of zero, so octetry used the size of the frame. This is common on the sending machine: the network card splits large packets and fills the length in after the capture (segmentation offload). Capture on another machine to see the packets as they really travel.",
            "Le paquet IP annonce une longueur nulle, donc octetry a utilisé la taille de la trame. C'est courant sur la machine émettrice\u{a0}: la carte réseau découpe les gros paquets et remplit la longueur après la capture (segmentation offload). Capture depuis une autre machine pour voir les paquets tels qu'ils circulent réellement.",
            "El paquete IP anuncia una longitud de cero, así que octetry usó el tamaño de la trama. Es habitual en el equipo emisor: la tarjeta de red divide los paquetes grandes y rellena la longitud después de la captura (segmentation offload). Captura desde otro equipo para ver los paquetes tal como circulan de verdad.",
            "Das IP-Paket gibt die Länge null an, deshalb hat octetry die Größe des Frames verwendet. Auf dem sendenden Gerät ist das üblich: Die Netzwerkkarte teilt große Pakete auf und trägt die Länge erst nach der Aufzeichnung ein (segmentation offload). Zeichne auf einem anderen Gerät auf, um die Pakete so zu sehen, wie sie wirklich unterwegs sind.",
            "В IP-пакете указана нулевая длина, поэтому octetry взял размер кадра. На отправляющем устройстве это обычное дело: сетевая карта делит большие пакеты и вписывает длину уже после захвата (segmentation offload). Выполни захват на другом устройстве, чтобы увидеть пакеты такими, какими они идут по сети."
        ),
        "reserved IPv4 flag is set" | "reserved TCP bits are set" => say!(
            lang,
            "A bit that the standard reserves is set, although it should be 0. Receivers normally ignore it; an experimental extension or faulty equipment can set it. Check whether every packet from this sender has it.",
            "Un bit réservé par la norme vaut 1 alors qu'il devrait valoir 0. Les destinataires l'ignorent normalement\u{a0}; une extension expérimentale ou un équipement défectueux peut le positionner. Vérifie si tous les paquets de cet émetteur sont dans ce cas.",
            "Un bit reservado por el estándar está a 1, aunque debería valer 0. Los receptores normalmente lo ignoran; puede activarlo una extensión experimental o un equipo defectuoso. Comprueba si ocurre en todos los paquetes de este emisor.",
            "Ein vom Standard reserviertes Bit ist gesetzt, obwohl es 0 sein sollte. Empfänger ignorieren es normalerweise; eine experimentelle Erweiterung oder ein fehlerhaftes Gerät kann es setzen. Prüfe, ob das bei allen Paketen dieses Absenders so ist.",
            "Зарезервированный стандартом бит равен 1, хотя должен быть равен 0. Получатели обычно его игнорируют; его может установить экспериментальное расширение или неисправное оборудование. Проверь, так ли это во всех пакетах этого отправителя."
        ),
        _ => {
            let text = translated(text, lang);
            say!(
                lang,
                "octetry noticed something unusual, but could keep reading: {text}. This is often a harmless habit of the program or device that sent the packet. Check whether its other packets show the same thing.",
                "octetry a remarqué quelque chose d'inhabituel, sans que cela gêne la lecture\u{a0}: «\u{a0}{text}\u{a0}». C'est souvent une particularité sans gravité du programme ou de l'appareil émetteur. Vérifie si ses autres paquets présentent la même chose.",
                "octetry notó algo poco habitual, pero pudo seguir leyendo: «{text}». Suele ser una particularidad inofensiva del programa o del dispositivo que envió el paquete. Comprueba si sus otros paquetes muestran lo mismo.",
                "octetry hat etwas Ungewöhnliches bemerkt, konnte aber weiterlesen: „{text}“. Oft ist das eine harmlose Eigenheit des Programms oder Geräts, das das Paket gesendet hat. Prüfe, ob seine anderen Pakete dasselbe zeigen.",
                "octetry заметил нечто необычное, но смог продолжить чтение: «{text}». Часто это безобидная особенность программы или устройства, отправившего пакет. Проверь, наблюдается ли то же самое в других его пакетах."
            )
        }
    }
}

/// Wording of a text of the dissectors, or the original one if it is not known.
fn translated(text: &'static str, lang: Lang) -> &'static str {
    TEXTS.iter().find(|texts| texts[0] == text).map_or(text, |texts| lang.pick(*texts))
}

/// Texts that the dissectors write in English, in the order of [`Lang::ALL`].
const TEXTS: &[[&str; 5]] = &[
    // Anomalies.
    [
        "total length is zero, using the frame length",
        "la longueur totale est nulle, la taille de la trame est utilisée",
        "la longitud total es cero, se usa el tamaño de la trama",
        "die Gesamtlänge ist null, die Größe des Frames wird verwendet",
        "общая длина равна нулю, используется размер кадра",
    ],
    [
        "payload length is zero, using the frame length",
        "la longueur des données est nulle, la taille de la trame est utilisée",
        "la longitud de los datos es cero, se usa el tamaño de la trama",
        "die Länge der Nutzdaten ist null, die Größe des Frames wird verwendet",
        "длина данных равна нулю, используется размер кадра",
    ],
    [
        "reserved IPv4 flag is set",
        "l'indicateur IPv4 réservé vaut 1",
        "el flag reservado de IPv4 está activado",
        "das reservierte IPv4-Flag ist gesetzt",
        "установлен зарезервированный флаг IPv4",
    ],
    [
        "reserved TCP bits are set",
        "des bits TCP réservés valent 1",
        "hay bits reservados de TCP activados",
        "reservierte TCP-Bits sind gesetzt",
        "установлены зарезервированные биты TCP",
    ],
    [
        "routing header type 0 is deprecated",
        "l'en-tête de routage de type 0 est abandonné",
        "la cabecera de enrutamiento de tipo 0 está obsoleta",
        "der Routing-Header vom Typ 0 ist veraltet",
        "заголовок маршрутизации типа 0 устарел",
    ],
    [
        "window scale is above 14, receivers use 14",
        "l'échelle de fenêtre dépasse 14, les destinataires utilisent 14",
        "la escala de ventana supera 14, los receptores usan 14",
        "die Fensterskalierung liegt über 14, Empfänger verwenden 14",
        "масштаб окна больше 14, получатели используют 14",
    ],
    [
        "no checksum, which IPv6 allows only for tunnels",
        "pas de somme de contrôle, ce qu'IPv6 n'autorise que pour les tunnels",
        "sin suma de comprobación, algo que IPv6 solo permite en túneles",
        "keine Prüfsumme, was IPv6 nur für Tunnel erlaubt",
        "нет контрольной суммы, IPv6 допускает это только для туннелей",
    ],
    [
        "VLAN ID 4095 is reserved",
        "le numéro de VLAN 4095 est réservé",
        "el número de VLAN 4095 está reservado",
        "die VLAN-ID 4095 ist reserviert",
        "номер VLAN 4095 зарезервирован",
    ],
    [
        "unsupported address family",
        "famille d'adresses non prise en charge",
        "familia de direcciones no admitida",
        "Adressfamilie nicht unterstützt",
        "семейство адресов не поддерживается",
    ],
    [
        "DHCP options without an end marker",
        "options DHCP sans marqueur de fin",
        "opciones DHCP sin marca de fin",
        "DHCP-Optionen ohne Endmarkierung",
        "опции DHCP без метки конца",
    ],
    [
        "no DHCP magic cookie: plain BOOTP",
        "pas de valeur d'identification DHCP, c'est du simple BOOTP",
        "sin el valor que identifica a DHCP, es BOOTP simple",
        "DHCP-Kennwert fehlt, es ist einfaches BOOTP",
        "нет опознавательного значения DHCP, это обычный BOOTP",
    ],
    [
        "QUIC fixed bit is clear",
        "le bit fixe de QUIC vaut 0",
        "el bit fijo de QUIC vale 0",
        "das feste Bit von QUIC ist 0",
        "фиксированный бит QUIC равен 0",
    ],
    [
        "data after the DNS message",
        "données après le message DNS",
        "datos después del mensaje DNS",
        "Daten nach der DNS-Nachricht",
        "данные после сообщения DNS",
    ],
    [
        "folded HTTP header line",
        "ligne d'en-tête HTTP repliée sur plusieurs lignes",
        "línea de cabecera HTTP partida en varias líneas",
        "auf mehrere Zeilen umbrochene HTTP-Headerzeile",
        "строка заголовка HTTP перенесена на несколько строк",
    ],
    [
        "unused bytes at the end of a structure",
        "octets inutilisés à la fin d'une structure",
        "bytes sin usar al final de una estructura",
        "ungenutzte Bytes am Ende einer Struktur",
        "неиспользуемые байты в конце структуры",
    ],
    [
        "captured length exceeds original length",
        "la longueur capturée dépasse la longueur d'origine",
        "la longitud capturada supera la longitud original",
        "die aufgezeichnete Länge übersteigt die ursprüngliche Länge",
        "захваченная длина больше исходной",
    ],
    // Specification errors.
    [
        "management address without address family",
        "adresse d'administration sans famille d'adresses",
        "dirección de gestión sin familia de direcciones",
        "Verwaltungsadresse ohne Adressfamilie",
        "адрес управления без семейства адресов",
    ],
    [
        "values 1501 to 1535 are neither a length nor an EtherType",
        "les valeurs 1501 à 1535 ne sont ni une longueur ni un EtherType",
        "los valores de 1501 a 1535 no son ni una longitud ni un EtherType",
        "die Werte 1501 bis 1535 sind weder eine Länge noch ein EtherType",
        "значения от 1501 до 1535 — это не длина и не EtherType",
    ],
    [
        "neighbor discovery option has a length of zero",
        "une option de découverte des voisins a une longueur nulle",
        "una opción de descubrimiento de vecinos tiene longitud cero",
        "eine Option der Nachbarerkennung hat die Länge null",
        "у опции обнаружения соседей нулевая длина",
    ],
    [
        "prefix length is above 128 bits",
        "la longueur du préfixe dépasse 128 bits",
        "la longitud del prefijo supera los 128 bits",
        "die Präfixlänge liegt über 128 Bit",
        "длина префикса больше 128 бит",
    ],
    [
        "route option has no pointer",
        "l'option de route n'a pas de pointeur",
        "la opción de ruta no tiene puntero",
        "die Routen-Option hat keinen Zeiger",
        "в опции маршрута нет указателя",
    ],
    [
        "route option does not hold a whole number of addresses",
        "l'option de route ne contient pas un nombre entier d'adresses",
        "la opción de ruta no contiene un número entero de direcciones",
        "die Routen-Option enthält keine ganze Zahl von Adressen",
        "опция маршрута содержит нецелое число адресов",
    ],
    [
        "timestamp option is too short for its flag",
        "l'option d'horodatage est trop courte pour son indicateur",
        "la opción de marca de tiempo es demasiado corta para su flag",
        "die Zeitstempel-Option ist zu kurz für ihr Flag",
        "опция метки времени слишком короткая для своего флага",
    ],
    [
        "last option has no length byte",
        "la dernière option n'a pas d'octet de longueur",
        "la última opción no tiene byte de longitud",
        "die letzte Option hat kein Längenbyte",
        "у последней опции нет байта длины",
    ],
    [
        "SACK option does not hold a whole number of blocks",
        "l'option SACK ne contient pas un nombre entier de blocs",
        "la opción SACK no contiene un número entero de bloques",
        "die SACK-Option enthält keine ganze Zahl von Blöcken",
        "опция SACK содержит нецелое число блоков",
    ],
    // Names of lengths.
    [
        "header length",
        "longueur de l'en-tête",
        "longitud de la cabecera",
        "Header-Länge",
        "длина заголовка",
    ],
    ["total length", "longueur totale", "longitud total", "Gesamtlänge", "общая длина"],
    [
        "payload length",
        "longueur des données",
        "longitud de los datos",
        "Länge der Nutzdaten",
        "длина данных",
    ],
    [
        "datagram length",
        "longueur du datagramme",
        "longitud del datagrama",
        "Datagrammlänge",
        "длина датаграммы",
    ],
    [
        "option length",
        "longueur d'une option",
        "longitud de una opción",
        "Länge einer Option",
        "длина опции",
    ],
    [
        "option data length",
        "longueur des données d'une option",
        "longitud de los datos de una opción",
        "Datenlänge einer Option",
        "длина данных опции",
    ],
    [
        "MSS option length",
        "longueur de l'option MSS",
        "longitud de la opción MSS",
        "Länge der MSS-Option",
        "длина опции MSS",
    ],
    [
        "window scale option length",
        "longueur de l'option d'échelle de fenêtre",
        "longitud de la opción de escala de ventana",
        "Länge der Option zur Fensterskalierung",
        "длина опции масштаба окна",
    ],
    [
        "SACK permitted option length",
        "longueur de l'option «\u{a0}SACK permitted\u{a0}»",
        "longitud de la opción «SACK permitted»",
        "Länge der Option „SACK permitted“",
        "длина опции «SACK permitted»",
    ],
    [
        "timestamps option length",
        "longueur de l'option d'horodatage",
        "longitud de la opción de marcas de tiempo",
        "Länge der Zeitstempel-Option",
        "длина опции меток времени",
    ],
    [
        "router alert option length",
        "longueur de l'option d'alerte aux routeurs",
        "longitud de la opción de alerta a los routers",
        "Länge der Router-Alert-Option",
        "длина опции оповещения маршрутизаторов",
    ],
];
