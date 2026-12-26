import type { Lang } from "../backend/types";

/** A walk through `fixtures/demo.pcap`, the sample shipped with the application. */
export interface Step {
  /** Packet to show, and the tab of the inspector that makes the point. */
  packet: number | null;
  tab: "overview" | "stream";
  text: Record<Lang, { title: string; body: string }>;
}

export const steps: Step[] = [
  {
    packet: null, tab: "overview",
    text: {
      en: { title: "Your computer talks all the time", body: "Each line is one message sent on the network. This sample shows a computer joining a network and opening two web sites." },
      fr: { title: "Ton ordinateur parle sans arrêt", body: "Chaque ligne est un message envoyé sur le réseau. Cet exemple montre un ordinateur qui se connecte et ouvre deux sites web." },
      es: { title: "Tu ordenador habla sin parar", body: "Cada línea es un mensaje enviado por la red. Este ejemplo muestra un ordenador que se conecta a una red y abre dos sitios web." },
      de: { title: "Dein Computer redet ständig", body: "Jede Zeile ist eine Nachricht im Netzwerk. Dieses Beispiel zeigt einen Computer, der einem Netzwerk beitritt und zwei Websites öffnet." },
      ru: { title: "Твой компьютер всё время разговаривает", body: "Каждая строка — сообщение, отправленное по сети. В этом примере компьютер подключается к сети и открывает два сайта." },
    },
  },
  {
    packet: 8, tab: "overview",
    text: {
      en: { title: "Every message is explained", body: "Here the computer asks where to find www.example.com. The panel says so in one sentence, then shows each part of the message." },
      fr: { title: "Chaque message est expliqué", body: "Ici, l'ordinateur demande où trouver www.example.com. Le panneau le dit en une phrase, puis montre chaque partie du message." },
      es: { title: "Cada mensaje se explica", body: "Aquí el ordenador pregunta dónde está www.example.com. El panel lo dice en una frase y luego muestra cada parte del mensaje." },
      de: { title: "Jede Nachricht wird erklärt", body: "Hier fragt der Computer, wo www.example.com zu finden ist. Das Feld sagt es in einem Satz und zeigt dann jeden Teil der Nachricht." },
      ru: { title: "Каждое сообщение объяснено", body: "Здесь компьютер спрашивает, где находится www.example.com. Панель говорит об этом одной фразой, а затем показывает каждую часть сообщения." },
    },
  },
  {
    packet: 13, tab: "stream",
    text: {
      en: { title: "Without encryption, everything can be read", body: "This site uses HTTP. The whole page is there, in plain text, for anyone on the way." },
      fr: { title: "Sans chiffrement, tout se lit", body: "Ce site utilise HTTP. La page entière est là, en clair, pour quiconque se trouve sur le trajet." },
      es: { title: "Sin cifrado, todo se puede leer", body: "Este sitio usa HTTP. La página entera está ahí, en texto claro, para cualquiera que esté en el camino." },
      de: { title: "Ohne Verschlüsselung ist alles lesbar", body: "Diese Website nutzt HTTP. Die ganze Seite steht im Klartext da, für jeden auf dem Weg." },
      ru: { title: "Без шифрования можно прочитать всё", body: "Этот сайт использует HTTP. Вся страница видна открытым текстом любому, кто находится на пути." },
    },
  },
  {
    packet: 32, tab: "stream",
    text: {
      en: { title: "With encryption, only the name shows", body: "This site uses HTTPS. You can see which site is visited, not what is said." },
      fr: { title: "Avec chiffrement, seul le nom se voit", body: "Ce site utilise HTTPS. On voit quel site est visité, pas ce qui s'y dit." },
      es: { title: "Con cifrado, solo se ve el nombre", body: "Este sitio usa HTTPS. Se ve qué sitio se visita, no lo que se dice." },
      de: { title: "Mit Verschlüsselung ist nur der Name sichtbar", body: "Diese Website nutzt HTTPS. Man sieht, welche Website besucht wird, nicht, was gesagt wird." },
      ru: { title: "С шифрованием видно только имя", body: "Этот сайт использует HTTPS. Видно, какой сайт посещают, но не то, что передаётся." },
    },
  },
  {
    packet: 61, tab: "overview",
    text: {
      en: { title: "Problems stand out", body: "This message is damaged. The panel says what is wrong and where it may come from. The triangle at the top shows only such messages." },
      fr: { title: "Les problèmes sautent aux yeux", body: "Ce message est abîmé. Le panneau dit ce qui cloche et d'où cela peut venir. Le triangle, en haut, n'affiche que ces messages." },
      es: { title: "Los problemas saltan a la vista", body: "Este mensaje está dañado. El panel dice qué falla y de dónde puede venir. El triángulo de arriba muestra solo esos mensajes." },
      de: { title: "Probleme fallen auf", body: "Diese Nachricht ist beschädigt. Das Feld sagt, was nicht stimmt und woher es kommen kann. Das Dreieck oben zeigt nur solche Nachrichten." },
      ru: { title: "Проблемы сразу заметны", body: "Это сообщение повреждено. Панель говорит, что не так и откуда это могло взяться. Треугольник вверху показывает только такие сообщения." },
    },
  },
  {
    packet: null, tab: "overview",
    text: {
      en: { title: "Your turn", body: "Open a capture of your own, or watch your network live with the button at the top." },
      fr: { title: "À toi", body: "Ouvre une de tes captures, ou observe ton réseau en direct avec le bouton en haut." },
      es: { title: "Te toca", body: "Abre una captura tuya u observa tu red en directo con el botón de arriba." },
      de: { title: "Jetzt bist du dran", body: "Öffne einen eigenen Mitschnitt oder beobachte dein Netzwerk live mit dem Knopf oben." },
      ru: { title: "Твоя очередь", body: "Открой свою запись или наблюдай за своей сетью в реальном времени с помощью кнопки вверху." },
    },
  },
];
