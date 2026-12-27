//! What tunnels do: WireGuard, VXLAN and GRE.
//!
//! VXLAN and GRE are only described when what they carry is not.

use crate::local::{Ends, Texts};
use crate::lookup::number;
use crate::{Lang, say};
use octetry_core::LayerView;

pub(crate) fn describe(
    name: &str,
    layer: LayerView<'_>,
    (src, dst): Ends<'_>,
    lang: Lang,
) -> Option<Texts> {
    Some(match name {
        "wg" => match number(layer, "wg.type")? {
            1 => (
                say!(
                    lang,
                    "Opens a WireGuard tunnel",
                    "Ouvre un tunnel WireGuard",
                    "Abre un túnel WireGuard",
                    "Öffnet einen WireGuard-Tunnel",
                    "Открывает туннель WireGuard"
                ),
                say!(
                    lang,
                    "{src} asks {dst} to open an encrypted tunnel (WireGuard). This is also repeated every few minutes to change the keys.",
                    "{src} demande à {dst} d'ouvrir un tunnel chiffré (WireGuard). Cela se répète aussi toutes les quelques minutes pour changer les clés.",
                    "{src} pide a {dst} que abra un túnel cifrado (WireGuard). También se repite cada pocos minutos para cambiar las claves.",
                    "{src} bittet {dst}, einen verschlüsselten Tunnel zu öffnen (WireGuard). Das wiederholt sich alle paar Minuten, um die Schlüssel zu wechseln.",
                    "{src} просит {dst} открыть зашифрованный туннель (WireGuard). Это повторяется каждые несколько минут для смены ключей."
                ),
            ),
            2 => (
                say!(
                    lang,
                    "Accepts the WireGuard tunnel",
                    "Accepte le tunnel WireGuard",
                    "Acepta el túnel WireGuard",
                    "Nimmt den WireGuard-Tunnel an",
                    "Принимает туннель WireGuard"
                ),
                say!(
                    lang,
                    "{src} accepts the encrypted tunnel asked by {dst} (WireGuard). Data can now be exchanged.",
                    "{src} accepte le tunnel chiffré demandé par {dst} (WireGuard). Les données peuvent maintenant circuler.",
                    "{src} acepta el túnel cifrado pedido por {dst} (WireGuard). Ya se pueden intercambiar datos.",
                    "{src} nimmt den von {dst} gewünschten verschlüsselten Tunnel an (WireGuard). Nun können Daten fließen.",
                    "{src} принимает зашифрованный туннель, который запросил {dst} (WireGuard). Теперь можно передавать данные."
                ),
            ),
            3 => (
                say!(
                    lang,
                    "Asks to prove the address first",
                    "Demande d'abord une preuve d'adresse",
                    "Pide antes una prueba de dirección",
                    "Verlangt zuerst einen Adressnachweis",
                    "Сначала просит подтвердить адрес"
                ),
                say!(
                    lang,
                    "{src} is overloaded and asks {dst} to prove its address before opening the tunnel (WireGuard).",
                    "{src} est surchargé et demande à {dst} de prouver son adresse avant d'ouvrir le tunnel (WireGuard).",
                    "{src} está sobrecargado y pide a {dst} que demuestre su dirección antes de abrir el túnel (WireGuard).",
                    "{src} ist überlastet und verlangt von {dst} einen Nachweis der Adresse, bevor der Tunnel geöffnet wird (WireGuard).",
                    "{src} перегружен и просит {dst} подтвердить адрес, прежде чем открыть туннель (WireGuard)."
                ),
            ),
            4 if number(layer, "wg.keepalive") == Some(1) => (
                say!(
                    lang,
                    "Keeps the WireGuard tunnel open",
                    "Garde le tunnel WireGuard ouvert",
                    "Mantiene abierto el túnel WireGuard",
                    "Hält den WireGuard-Tunnel offen",
                    "Поддерживает туннель WireGuard"
                ),
                say!(
                    lang,
                    "{src} sends {dst} an empty message to keep the encrypted tunnel open (WireGuard).",
                    "{src} envoie à {dst} un message vide pour garder le tunnel chiffré ouvert (WireGuard).",
                    "{src} envía a {dst} un mensaje vacío para mantener abierto el túnel cifrado (WireGuard).",
                    "{src} sendet {dst} eine leere Nachricht, um den verschlüsselten Tunnel offen zu halten (WireGuard).",
                    "{src} отправляет {dst} пустое сообщение, чтобы поддержать зашифрованный туннель (WireGuard)."
                ),
            ),
            4 => (
                say!(
                    lang,
                    "Encrypted data in a WireGuard tunnel",
                    "Données chiffrées dans un tunnel WireGuard",
                    "Datos cifrados en un túnel WireGuard",
                    "Verschlüsselte Daten im WireGuard-Tunnel",
                    "Шифрованные данные в туннеле WireGuard"
                ),
                say!(
                    lang,
                    "{src} sends encrypted data to {dst} through a tunnel (WireGuard). What it carries, and for which site, cannot be read here.",
                    "{src} envoie des données chiffrées à {dst} dans un tunnel (WireGuard). Impossible de lire ici ce qu'il transporte, ni vers quel site.",
                    "{src} envía datos cifrados a {dst} por un túnel (WireGuard). Aquí no se puede leer qué lleva ni para qué sitio.",
                    "{src} sendet {dst} verschlüsselte Daten durch einen Tunnel (WireGuard). Was er enthält und für welche Website, ist hier nicht lesbar.",
                    "{src} отправляет {dst} зашифрованные данные через туннель (WireGuard). Что в нём и для какого сайта, здесь прочитать нельзя."
                ),
            ),
            _ => return None,
        },
        "vxlan" => {
            let id = number(layer, "vxlan.vni")?;
            (
                say!(
                    lang,
                    "Frame of the virtual network {id}",
                    "Trame du réseau virtuel {id}",
                    "Trama de la red virtual {id}",
                    "Frame des virtuellen Netzes {id}",
                    "Кадр виртуальной сети {id}"
                ),
                say!(
                    lang,
                    "{src} carries a frame of the virtual network {id} to {dst} (VXLAN).",
                    "{src} transporte une trame du réseau virtuel {id} vers {dst} (VXLAN).",
                    "{src} lleva una trama de la red virtual {id} a {dst} (VXLAN).",
                    "{src} überträgt einen Frame des virtuellen Netzes {id} an {dst} (VXLAN).",
                    "{src} передаёт кадр виртуальной сети {id} для {dst} (VXLAN)."
                ),
            )
        }
        // Without the kind of packet, the header is cut.
        "gre" => {
            number(layer, "gre.proto")?;
            (
                say!(
                    lang,
                    "Packet in a GRE tunnel",
                    "Paquet dans un tunnel GRE",
                    "Paquete en un túnel GRE",
                    "Paket in einem GRE-Tunnel",
                    "Пакет в туннеле GRE"
                ),
                say!(
                    lang,
                    "{src} sends {dst} a packet through a tunnel that is not encrypted (GRE).",
                    "{src} envoie à {dst} un paquet dans un tunnel non chiffré (GRE).",
                    "{src} envía a {dst} un paquete por un túnel sin cifrar (GRE).",
                    "{src} sendet {dst} ein Paket durch einen unverschlüsselten Tunnel (GRE).",
                    "{src} отправляет {dst} пакет через незашифрованный туннель (GRE)."
                ),
            )
        }
        _ => return None,
    })
}
