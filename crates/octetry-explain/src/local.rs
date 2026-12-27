//! What the messages of the local network do: time, multicast groups, discovery of devices.
//!
//! Each function returns the headline, then the summary.

use crate::lookup::{address, number, quote, text};
use crate::{Lang, say};
use octetry_core::{Address, LayerView};

/// A headline and a summary.
pub(crate) type Texts = (String, String);
/// Source and destination of the packet, as text.
pub(crate) type Ends<'a> = (&'a str, &'a str);

pub(crate) fn describe(
    name: &str,
    layer: LayerView<'_>,
    ends: Ends<'_>,
    lang: Lang,
) -> Option<Texts> {
    match name {
        "ntp" => ntp(layer, ends, lang),
        "igmp" => igmp(layer, ends.0, lang),
        "lldp" => lldp(layer, ends.0, lang),
        "ssdp" => ssdp(layer, ends, lang),
        _ => crate::tunnels::describe(name, layer, ends, lang)
            .or_else(|| crate::servers::describe(name, layer, ends, lang))
            .or_else(|| crate::devices::describe(name, layer, ends, lang)),
    }
}

fn ntp(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    let mode = number(layer, "ntp.flags.mode")?;
    if mode == 3 {
        return Some((
            say!(
                lang,
                "Asks for the time",
                "Demande l'heure",
                "Pide la hora",
                "Fragt nach der Uhrzeit",
                "Спрашивает время"
            ),
            say!(
                lang,
                "{src} asks {dst} for the time, to check or set its clock (NTP).",
                "{src} demande l'heure à {dst}, pour vérifier ou régler son horloge (NTP).",
                "{src} pide la hora a {dst}, para comprobar o ajustar su reloj (NTP).",
                "{src} fragt {dst} nach der Uhrzeit, um die eigene Uhr zu prüfen oder zu stellen (NTP).",
                "{src} спрашивает время у {dst}, чтобы проверить или выставить свои часы (NTP)."
            ),
        ));
    }
    if !matches!(mode, 4 | 5) {
        return None;
    }
    let stratum = number(layer, "ntp.stratum")?;
    if stratum == 0 {
        let code = text(layer, "ntp.refid.code")
            .map(|code| {
                say!(
                    lang,
                    " Code: {code}.",
                    " Code\u{a0}: {code}.",
                    " Código: {code}.",
                    " Kürzel: {code}.",
                    " Код: {code}."
                )
            })
            .unwrap_or_default();
        return Some((
            say!(
                lang,
                "Does not give the time",
                "Ne donne pas l'heure",
                "No da la hora",
                "Nennt keine Uhrzeit",
                "Не сообщает время"
            ),
            say!(
                lang,
                "{src} answers {dst} without giving a usable time (NTP).{code} A server does this for example when it receives too many requests.",
                "{src} répond à {dst} sans donner d'heure utilisable (NTP).{code} Un serveur le fait par exemple quand il reçoit trop de demandes.",
                "{src} responde a {dst} sin dar una hora utilizable (NTP).{code} Un servidor lo hace, por ejemplo, cuando recibe demasiadas peticiones.",
                "{src} antwortet {dst}, ohne eine brauchbare Uhrzeit zu nennen (NTP).{code} Ein Server tut das zum Beispiel bei zu vielen Anfragen.",
                "{src} отвечает {dst}, но не сообщает пригодного времени (NTP).{code} Сервер поступает так, например, при слишком частых запросах."
            ),
        ));
    }
    // Leap indicator 3 and stratum 16 both mean that the clock is not set.
    if stratum >= 16 || number(layer, "ntp.flags.li") == Some(3) {
        return Some((
            say!(
                lang,
                "Says that its clock is not set",
                "Dit que son horloge n'est pas à l'heure",
                "Dice que su reloj no está en hora",
                "Meldet, dass die eigene Uhr nicht gestellt ist",
                "Сообщает, что его часы не выставлены"
            ),
            say!(
                lang,
                "{src} tells {dst} that its own clock is not synchronized, so its time must not be used (NTP). This is normal just after it starts.",
                "{src} indique à {dst} que sa propre horloge n'est pas synchronisée\u{a0}: son heure ne doit pas être utilisée (NTP). C'est normal juste après son démarrage.",
                "{src} indica a {dst} que su propio reloj no está sincronizado, así que su hora no debe usarse (NTP). Es normal justo después de arrancar.",
                "{src} teilt {dst} mit, dass die eigene Uhr nicht synchronisiert ist; ihre Zeit darf nicht verwendet werden (NTP). Kurz nach dem Start ist das normal.",
                "{src} сообщает {dst}, что его часы не синхронизированы и их время использовать нельзя (NTP). Сразу после запуска это нормально."
            ),
        ));
    }
    Some((
        say!(
            lang,
            "Gives the time",
            "Donne l'heure",
            "Da la hora",
            "Nennt die Uhrzeit",
            "Сообщает время"
        ),
        say!(
            lang,
            "{src} gives the time to {dst} (NTP). Distance to a reference clock: {stratum}, where 1 is the closest.",
            "{src} donne l'heure à {dst} (NTP). Distance jusqu'à une horloge de référence\u{a0}: {stratum}, 1 étant la plus proche.",
            "{src} da la hora a {dst} (NTP). Distancia a un reloj de referencia: {stratum}, siendo 1 la más cercana.",
            "{src} nennt {dst} die Uhrzeit (NTP). Abstand zu einer Referenzuhr: {stratum}; 1 ist am nächsten.",
            "{src} сообщает время {dst} (NTP). Расстояние до эталонных часов: {stratum}; 1 — ближе всего."
        ),
    ))
}

/// What a device says about a group.
enum Membership {
    Member,
    Leaves,
}

fn igmp(layer: LayerView<'_>, src: &str, lang: Lang) -> Option<Texts> {
    let kind = number(layer, "igmp.type")?;
    let membership = match kind {
        0x11 => return Some(igmp_query(layer, src, lang)),
        0x12 | 0x16 => Membership::Member,
        0x17 => Membership::Leaves,
        0x22 => {
            // Several groups, or a list of sources, do not fit in a simple sentence.
            let is_simple = number(layer, "igmp.num_grp_recs") == Some(1)
                && number(layer, "igmp.num_src") == Some(0);
            match number(layer, "igmp.record_type").filter(|_| is_simple) {
                Some(2 | 4) => Membership::Member,
                Some(3) => Membership::Leaves,
                _ => {
                    return Some((
                        say!(
                            lang,
                            "Updates its multicast groups",
                            "Met à jour ses groupes multicast",
                            "Actualiza sus grupos multicast",
                            "Aktualisiert seine Multicast-Gruppen",
                            "Обновляет свои группы multicast"
                        ),
                        say!(
                            lang,
                            "{src} tells the routers which multicast groups it wants to receive (IGMP). Such groups carry one stream to several devices, for example television.",
                            "{src} indique aux routeurs les groupes multicast qu'il veut recevoir (IGMP). Ces groupes portent un même flux vers plusieurs machines, par exemple la télévision.",
                            "{src} indica a los routers qué grupos multicast quiere recibir (IGMP). Estos grupos llevan un mismo flujo a varios dispositivos, por ejemplo la televisión.",
                            "{src} teilt den Routern mit, welche Multicast-Gruppen gewünscht sind (IGMP). Solche Gruppen bringen einen Datenstrom zu mehreren Geräten, etwa Fernsehen.",
                            "{src} сообщает маршрутизаторам, какие группы multicast ему нужны (IGMP). Такие группы доставляют один поток нескольким устройствам, например телевидение."
                        ),
                    ));
                }
            }
        }
        _ => return None,
    };
    let group = address(layer, "igmp.maddr")?;
    Some(match membership {
        Membership::Member => (
            say!(
                lang,
                "Follows the group {group}",
                "Suit le groupe {group}",
                "Sigue el grupo {group}",
                "Folgt der Gruppe {group}",
                "Следит за группой {group}"
            ),
            say!(
                lang,
                "{src} tells the routers that it wants to receive what is sent to the group {group} (IGMP).",
                "{src} indique aux routeurs qu'il veut recevoir ce qui est envoyé au groupe {group} (IGMP).",
                "{src} indica a los routers que quiere recibir lo que se envía al grupo {group} (IGMP).",
                "{src} teilt den Routern mit, dass Daten an die Gruppe {group} gewünscht sind (IGMP).",
                "{src} сообщает маршрутизаторам, что хочет получать данные группы {group} (IGMP)."
            ),
        ),
        Membership::Leaves => (
            say!(
                lang,
                "Leaves the group {group}",
                "Quitte le groupe {group}",
                "Deja el grupo {group}",
                "Verlässt die Gruppe {group}",
                "Покидает группу {group}"
            ),
            say!(
                lang,
                "{src} tells the routers that it no longer needs what is sent to the group {group} (IGMP).",
                "{src} indique aux routeurs qu'il n'a plus besoin de ce qui est envoyé au groupe {group} (IGMP).",
                "{src} indica a los routers que ya no necesita lo que se envía al grupo {group} (IGMP).",
                "{src} teilt den Routern mit, dass Daten an die Gruppe {group} nicht mehr gebraucht werden (IGMP).",
                "{src} сообщает маршрутизаторам, что данные группы {group} ему больше не нужны (IGMP)."
            ),
        ),
    })
}

fn igmp_query(layer: LayerView<'_>, src: &str, lang: Lang) -> Texts {
    let any = Address::Ipv4([0; 4].into());
    match address(layer, "igmp.maddr").filter(|group| *group != any) {
        Some(group) => (
            say!(
                lang,
                "Who follows the group {group}?",
                "Qui suit le groupe {group}\u{a0}?",
                "¿Quién sigue el grupo {group}?",
                "Wer folgt der Gruppe {group}?",
                "Кто следит за группой {group}?"
            ),
            say!(
                lang,
                "The router {src} asks whether a device still wants to receive the group {group} (IGMP).",
                "Le routeur {src} demande si une machine veut encore recevoir le groupe {group} (IGMP).",
                "El router {src} pregunta si algún dispositivo quiere seguir recibiendo el grupo {group} (IGMP).",
                "Der Router {src} fragt, ob ein Gerät die Gruppe {group} noch empfangen möchte (IGMP).",
                "Маршрутизатор {src} спрашивает, нужна ли ещё кому-нибудь группа {group} (IGMP)."
            ),
        ),
        None => (
            say!(
                lang,
                "Asks who follows multicast groups",
                "Demande qui suit des groupes multicast",
                "Pregunta quién sigue grupos multicast",
                "Fragt, wer Multicast-Gruppen folgt",
                "Спрашивает, кто следит за группами"
            ),
            say!(
                lang,
                "The router {src} asks every device which multicast groups it wants to receive (IGMP). It repeats this question regularly.",
                "Le routeur {src} demande à toutes les machines quels groupes multicast elles veulent recevoir (IGMP). Il répète cette question régulièrement.",
                "El router {src} pregunta a todos los dispositivos qué grupos multicast quieren recibir (IGMP). Repite esta pregunta con regularidad.",
                "Der Router {src} fragt alle Geräte, welche Multicast-Gruppen sie empfangen möchten (IGMP). Diese Frage wiederholt er regelmäßig.",
                "Маршрутизатор {src} спрашивает все устройства, какие группы multicast им нужны (IGMP). Этот вопрос он регулярно повторяет."
            ),
        ),
    }
}

fn lldp(layer: LayerView<'_>, src: &str, lang: Lang) -> Option<Texts> {
    // The standard requires it in every message.
    let ttl = number(layer, "lldp.time_to_live")?;
    let device = text(layer, "lldp.tlv.system.name").map(|name| quote(&name, lang));
    let device = device.unwrap_or_else(|| src.to_owned());
    if ttl == 0 {
        return Some((
            say!(
                lang,
                "Leaves the network",
                "Quitte le réseau",
                "Deja la red",
                "Meldet sich vom Netz ab",
                "Покидает сеть"
            ),
            say!(
                lang,
                "The device {device} tells the one at the other end of the cable to forget it (LLDP). It is stopping, or its port changes.",
                "L'appareil {device} demande à celui qui est à l'autre bout du câble de l'oublier (LLDP). Il s'arrête, ou son port change.",
                "El dispositivo {device} pide al del otro extremo del cable que lo olvide (LLDP). Se está apagando o cambia de puerto.",
                "Das Gerät {device} bittet das am anderen Kabelende, es zu vergessen (LLDP). Es wird abgeschaltet, oder sein Port ändert sich.",
                "Устройство {device} просит соседа на другом конце кабеля забыть о нём (LLDP). Оно выключается, или меняется его порт."
            ),
        ));
    }
    let port = text(layer, "lldp.port.id")
        .map(|port| quote(&port, lang))
        .or_else(|| address(layer, "lldp.port.id.mac").map(|mac| mac.to_string()));
    let port = port
        .map(|port| {
            say!(
                lang,
                " Its port: {port}.",
                " Son port\u{a0}: {port}.",
                " Su puerto: {port}.",
                " Sein Port: {port}.",
                " Его порт: {port}."
            )
        })
        .unwrap_or_default();
    Some((
        say!(
            lang,
            "Introduces itself to its neighbor",
            "Se présente à son voisin",
            "Se presenta a su vecino",
            "Stellt sich dem Nachbargerät vor",
            "Представляется соседу"
        ),
        say!(
            lang,
            "The device {device} introduces itself to the one at the other end of the cable (LLDP).{port}",
            "L'appareil {device} se présente à celui qui est à l'autre bout du câble (LLDP).{port}",
            "El dispositivo {device} se presenta al del otro extremo del cable (LLDP).{port}",
            "Das Gerät {device} stellt sich dem am anderen Kabelende vor (LLDP).{port}",
            "Устройство {device} представляется соседу на другом конце кабеля (LLDP).{port}"
        ),
    ))
}

fn ssdp(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    let kind = |field| {
        text(layer, field)
            .map(|kind| {
                let kind = quote(&kind, lang);
                say!(
                    lang,
                    " Type: {kind}.",
                    " Type\u{a0}: {kind}.",
                    " Tipo: {kind}.",
                    " Typ: {kind}.",
                    " Тип: {kind}."
                )
            })
            .unwrap_or_default()
    };
    if number(layer, "ssdp.response.code").is_some() {
        let kind = kind("ssdp.st");
        return Some((
            say!(
                lang,
                "Answers a search for devices",
                "Répond à une recherche d'appareils",
                "Responde a una búsqueda de dispositivos",
                "Antwortet auf eine Gerätesuche",
                "Отвечает на поиск устройств"
            ),
            say!(
                lang,
                "{src} tells {dst} that it has what was searched (SSDP).{kind}",
                "{src} répond à {dst} qu'il a ce qui était cherché (SSDP).{kind}",
                "{src} responde a {dst} que tiene lo que se buscaba (SSDP).{kind}",
                "{src} teilt {dst} mit, das Gesuchte zu bieten (SSDP).{kind}",
                "{src} сообщает {dst}, что у него есть искомое (SSDP).{kind}"
            ),
        ));
    }
    let method = text(layer, "ssdp.method")?;
    if method == "M-SEARCH" {
        let kind = kind("ssdp.st");
        return Some((
            say!(
                lang,
                "Looks for devices on the local network",
                "Cherche des appareils sur le réseau local",
                "Busca dispositivos en la red local",
                "Sucht Geräte im lokalen Netz",
                "Ищет устройства в локальной сети"
            ),
            say!(
                lang,
                "{src} looks for devices on the local network, such as a television or a router (SSDP).{kind}",
                "{src} cherche des appareils sur le réseau local, comme une télévision ou une box (SSDP).{kind}",
                "{src} busca dispositivos en la red local, como un televisor o un router (SSDP).{kind}",
                "{src} sucht Geräte im lokalen Netz, etwa einen Fernseher oder einen Router (SSDP).{kind}",
                "{src} ищет устройства в локальной сети, например телевизор или маршрутизатор (SSDP).{kind}"
            ),
        ));
    }
    let kind = kind("ssdp.nt");
    if text(layer, "ssdp.nts").as_deref() == Some("ssdp:byebye") {
        return Some((
            say!(
                lang,
                "Says that it is leaving",
                "Annonce son départ",
                "Anuncia que se va",
                "Meldet sich ab",
                "Сообщает, что уходит"
            ),
            say!(
                lang,
                "{src} tells the local network that one of its services is no longer available (SSDP).{kind}",
                "{src} annonce au réseau local qu'un de ses services n'est plus disponible (SSDP).{kind}",
                "{src} anuncia a la red local que uno de sus servicios ya no está disponible (SSDP).{kind}",
                "{src} teilt dem lokalen Netz mit, dass einer der eigenen Dienste nicht mehr verfügbar ist (SSDP).{kind}",
                "{src} сообщает локальной сети, что одна из его служб больше недоступна (SSDP).{kind}"
            ),
        ));
    }
    Some((
        say!(
            lang,
            "Announces itself on the local network",
            "S'annonce sur le réseau local",
            "Se anuncia en la red local",
            "Meldet sich im lokalen Netz",
            "Объявляет о себе в локальной сети"
        ),
        say!(
            lang,
            "{src} tells the local network what it offers, so that other devices find it (SSDP).{kind}",
            "{src} annonce au réseau local ce qu'il propose, pour que les autres appareils le trouvent (SSDP).{kind}",
            "{src} anuncia a la red local lo que ofrece, para que otros dispositivos lo encuentren (SSDP).{kind}",
            "{src} teilt dem lokalen Netz die eigenen Angebote mit, damit andere Geräte sie finden (SSDP).{kind}",
            "{src} сообщает локальной сети, что он предлагает, чтобы другие устройства его нашли (SSDP).{kind}"
        ),
    ))
}
