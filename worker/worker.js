const ALLOWED_ORIGIN = "https://klaffky.github.io";

function corsHeaders(origin = "") {
  const allowed =
    origin === ALLOWED_ORIGIN || origin.endsWith(".github.io");

  return {
    "Access-Control-Allow-Origin": allowed ? origin : ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, X-Team-PIN, X-ADMIN-PIN",
    "Vary": "Origin"
  };
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const headers = corsHeaders(origin);
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    // Anmeldung: Die PIN wird serverseitig geprüft.
    if (url.pathname === "/api/auth" && request.method === "POST") {
      let body;

      try {
        body = await request.json();
      } catch {
        return Response.json(
          { error: "Ungültige Anfrage." },
          { status: 400, headers }
        );
      }

      const pin = String(body.pin || "");

      if (env.ADMIN_PIN && pin === env.ADMIN_PIN) {
        return Response.json(
          { ok: true, role: "admin" },
          { status: 200, headers }
        );
      }

      if (env.TEAM_PIN && pin === env.TEAM_PIN) {
        return Response.json(
          { ok: true, role: "team" },
          { status: 200, headers }
        );
      }

      return Response.json(
        { error: "PIN ist falsch." },
        { status: 401, headers }
      );
    }

    // Gemeinsame Liste lesen: Team und Admin.
    if (url.pathname === "/api/bookings" && request.method === "GET") {
      if (!env.BOOKINGS_KV) {
        return Response.json(
          { error: "BOOKINGS_KV ist nicht verbunden." },
          { status: 503, headers }
        );
      }

      const teamPin = request.headers.get("X-Team-PIN") || "";
      const adminPin = request.headers.get("X-ADMIN-PIN") || "";

      const authorized =
        (env.TEAM_PIN && teamPin === env.TEAM_PIN) ||
        (env.ADMIN_PIN && adminPin === env.ADMIN_PIN);

      if (!authorized) {
        return Response.json(
          { error: "Bitte zuerst anmelden." },
          { status: 401, headers }
        );
      }

      const saved = await env.BOOKINGS_KV.get("current-bookings");
      let bookings = [];

      try {
        bookings = saved ? JSON.parse(saved) : [];
      } catch {}

      return Response.json(
        { bookings: Array.isArray(bookings) ? bookings : [] },
        { status: 200, headers }
      );
    }

    // Gemeinsame Liste ändern.
    if (url.pathname === "/api/bookings" && request.method === "POST") {
      if (!env.BOOKINGS_KV) {
        return Response.json(
          { error: "BOOKINGS_KV ist nicht verbunden." },
          { status: 503, headers }
        );
      }

      const teamPin = request.headers.get("X-Team-PIN") || "";
      const adminPin = request.headers.get("X-ADMIN-PIN") || "";

      const isAdmin = Boolean(
        env.ADMIN_PIN && adminPin === env.ADMIN_PIN
      );

      const isTeam = Boolean(
        env.TEAM_PIN && teamPin === env.TEAM_PIN
      );

      if (!isAdmin && !isTeam) {
        return Response.json(
          { error: "Bitte zuerst anmelden." },
          { status: 401, headers }
        );
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return Response.json(
          { error: "Ungültiges JSON." },
          { status: 400, headers }
        );
      }

      // Team und Admin dürfen einzelne Häkchen ändern.
      if (body.action === "toggle") {
        const saved = await env.BOOKINGS_KV.get("current-bookings");
        let current = [];

        try {
          current = saved ? JSON.parse(saved) : [];
        } catch {}

        if (!Array.isArray(current)) current = [];

        const idx = current.findIndex(x =>
          (body.id && x.id &&
            String(x.id) === String(body.id)) ||
          (
            String(x.time || "") === String(body.time || "") &&
            Number(x.people) === Number(body.people) &&
            String(x.table || "") === String(body.table || "")
          )
        );

        if (idx < 0) {
          return Response.json(
            { error: "Reservierung nicht gefunden. Bitte Liste aktualisieren." },
            { status: 404, headers }
          );
        }

        current[idx] = {
          ...current[idx],
          done: Boolean(body.done)
        };

        if (!current[idx].id) {
          current[idx].id =
            String(body.id || ("res-" + current[idx].time + "-" + current[idx].people));
        }

        await env.BOOKINGS_KV.put(
          "current-bookings",
          JSON.stringify(current)
        );

        return Response.json(
          { ok: true, action: "toggle" },
          { status: 200, headers }
        );
      }

      // Alle anderen Änderungen sind ausschließlich Admins erlaubt.
      if (!isAdmin) {
        return Response.json(
          { error: "Nur Admins dürfen Reservierungen verwalten." },
          { status: 403, headers }
        );
      }

      if (!Array.isArray(body.bookings) || body.bookings.length > 500) {
        return Response.json(
          { error: "Ungültige Reservierungsliste." },
          { status: 400, headers }
        );
      }

      const clean = body.bookings.map((x, i) => ({
        id: String(x.id || ("res-" + Date.now() + "-" + i)).slice(0, 100),
        time: String(x.time || "").slice(0, 5),
        people: Math.max(0, Math.min(100, Number(x.people) || 0)),
        table: String(x.table || "").slice(0, 20),
        note: String(x.note || x.notes || "").slice(0, 300),
        group: String(x.group || "Neue Liste").slice(0, 100),
        done: Boolean(x.done)
      })).filter(x =>
        /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(x.time) &&
        x.people >= 1
      );

      await env.BOOKINGS_KV.put(
        "current-bookings",
        JSON.stringify(clean)
      );

      return Response.json(
        { ok: true, count: clean.length },
        { status: 200, headers }
      );
    }

    // Ab hier: KI-Erkennung per Gemini.
    if (request.method !== "POST") {
      return Response.json(
        { error: "Nur POST wird für die KI-Erkennung unterstützt." },
        { status: 405, headers }
      );
    }

    if (origin && origin !== ALLOWED_ORIGIN) {
      return Response.json(
        { error: "Unerlaubte Herkunft." },
        { status: 403, headers }
      );
    }

    if (!env.GEMINI_API_KEY) {
      return Response.json(
        { error: "GEMINI_API_KEY ist nicht eingerichtet." },
        { status: 500, headers }
      );
    }

    try {
      const body = await request.json();
      const imageBase64 = body.imageBase64;
      const mimeType = body.mimeType || "image/jpeg";

      // NEU: mode "menu" liest einen Essenszettel (Gericht + Anzahl, ohne Preise).
      const isMenu = body.mode === "menu";
      const known = Array.isArray(body.knownDishes)
        ? body.knownDishes
            .map(d => String(d).trim().slice(0, 140))
            .filter(Boolean)
            .slice(0, 60)
        : [];

      if (
        typeof imageBase64 !== "string" ||
        imageBase64.length < 100
      ) {
        return Response.json(
          { error: "Kein gültiges Bild erhalten." },
          { status: 400, headers }
        );
      }

      if (imageBase64.length > 16 * 1024 * 1024) {
        return Response.json(
          { error: "Bild zu groß. Bitte ein kleineres Foto verwenden." },
          { status: 413, headers }
        );
      }

      if (![
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/heic",
        "image/heif"
      ].includes(mimeType)) {
        return Response.json(
          { error: "Bildformat nicht unterstützt. Bitte JPG oder PNG verwenden." },
          { status: 415, headers }
        );
      }

      const reservationPrompt = `Du liest ein Foto einer handschriftlichen Restaurant-Reservierungsliste. Gib ausschließlich valides JSON in diesem Format zurück:
{"reservations":[{"time":"17:30","people":5,"table":"12","confidence":0.92}]}
Regeln:
- Erfasse pro eindeutig erkannter Reservierungszeile Uhrzeit, Personenzahl und Tischnummer, falls vorhanden.
- Uhrzeit im 24-Stunden-Format HH:MM.
- people muss eine ganze Zahl von 1 bis 100 sein.
- table ist eine Zeichenkette. Wenn keine Tischnummer erkennbar ist, gib einen leeren String zurück. Erfinde niemals eine Tischnummer.
- confidence ist eine Zahl zwischen 0 und 1 und beschreibt deine Sicherheit bei Uhrzeit und Personenzahl.
- Unterscheide sorgfältig handschriftliche 2 und 5. Rate nicht.
- "5 Ps" bedeutet 5 Personen, nicht 50.
- Ignoriere Namen, Notizen und Kategorien.
- Durchgestrichene oder stornierte Reservierungen auslassen.
- Keine erklärenden Texte außerhalb des JSON zurückgeben.`;

      const menuPrompt = `Du liest ein Foto oder einen Screenshot einer Essensbestellung für eine Reservierungsgruppe in einem Restaurant. Jede Zeile besteht aus einem Gericht und einer Anzahl (Stückzahl, meist in einer Spalte rechts daneben). Gib ausschließlich valides JSON in diesem Format zurück:
{"items":[{"name":"Entenkeule mit Apfelrotkohl o. Grünkohl, Kartoffelklößen","dish":"Entenkeule mit Apfelrotkohl o. Grünkohl, Kartoffelklößen","qty":9,"note":""}]}
Regeln:
- Pro Zeile mit einem Gericht ein Eintrag. Leere Zeilen und Überschriften auslassen.
- name: der Gerichtname wie auf dem Bild, aber OHNE Preis (z. B. "(19,50 €)" weglassen) und ohne führende Nummerierung wie "1 -".
- qty: die Anzahl als ganze Zahl von 0 bis 99. Steht keine Anzahl in der Zeile, ist qty 0.
- note: Steht bei der Anzahl ein Zusatz wie "(1x mit Kartoffelpüree)", gehört er als kurzer Text in note, und qty bleibt die Hauptzahl. Sonst leerer String.
- dish: Wähle aus der folgenden Liste bekannter Gerichte genau den Eintrag, der dieses Gericht beschreibt, und schreibe ihn Zeichen für Zeichen unverändert hin. Passt keiner sicher, ist dish null. Achte auf Varianten: "o." heißt "oder" (Kohl nach Wahl), "nur Apfelrotkohl" und "nur Grünkohl" sind eigene Gerichte.
- Erfinde keine Zeilen und rate keine Zahlen. Unterscheide sorgfältig 1 und 7 sowie 3 und 8.
- Keine erklärenden Texte außerhalb des JSON.
Bekannte Gerichte:
${known.map(d => "- " + d).join("\n")}`;

      const prompt = isMenu ? menuPrompt : reservationPrompt;

      const endpoint =
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent";

      const payload = {
        contents: [{
          parts: [
            { text: prompt },
            {
              inline_data: {
                mime_type: mimeType,
                data: imageBase64
              }
            }
          ]
        }],
        generationConfig: {
          responseMimeType: "application/json",
          temperature: 0.1
        }
      };

      let apiResponse;
      let responseText = "";

      for (let attempt = 0; attempt < 2; attempt++) {
        apiResponse = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": env.GEMINI_API_KEY
          },
          body: JSON.stringify(payload)
        });

        responseText = await apiResponse.text();

        if (
          ![429, 500, 503].includes(apiResponse.status) ||
          attempt === 1
        ) break;

        await new Promise(resolve => setTimeout(resolve, 900));
      }

      let apiData;

      try {
        apiData = JSON.parse(responseText);
      } catch {
        return Response.json(
          { error: "KI-Dienst antwortete nicht mit JSON. Bitte später erneut versuchen." },
          { status: 502, headers }
        );
      }

      if (!apiResponse.ok) {
        const busy = [429, 500, 503].includes(apiResponse.status);

        return Response.json(
          {
            error: busy
              ? "Der KI-Dienst ist gerade stark ausgelastet. Bitte erneut versuchen."
              : (apiData?.error?.message || "Der KI-Anbieter hat die Anfrage abgelehnt.")
          },
          { status: busy ? 503 : 502, headers }
        );
      }

      const raw = apiData?.candidates?.[0]?.content?.parts
        ?.map(part => part.text || "")
        .join("");

      if (!raw) {
        return Response.json(
          { error: "Die KI hat keine lesbare Antwort geliefert." },
          { status: 502, headers }
        );
      }

      let parsed;

      try {
        parsed = JSON.parse(raw);
      } catch {
        return Response.json(
          { error: "Die KI-Antwort war kein gültiges JSON." },
          { status: 502, headers }
        );
      }

      if (isMenu) {
        const items = (Array.isArray(parsed.items) ? parsed.items : [])
          .map(item => {
            const qty = Math.round(Number(item.qty));
            return {
              name: String(item.name || "").trim().slice(0, 140),
              // dish nur übernehmen, wenn es exakt in der Liste steht
              dish: known.includes(String(item.dish || "").trim())
                ? String(item.dish).trim()
                : null,
              qty: Number.isFinite(qty) ? Math.max(0, Math.min(99, qty)) : 0,
              note: String(item.note || "").trim().slice(0, 80)
            };
          })
          .filter(item => item.name || item.dish)
          .slice(0, 60);

        return Response.json(
          { items },
          { status: 200, headers }
        );
      }

      const reservations = (
        Array.isArray(parsed.reservations) ? parsed.reservations : []
      ).map(item => ({
        time: String(item.time || "").trim(),
        people: Number(item.people),
        table: String(item.table || "").trim().slice(0, 20),
        confidence: Number.isFinite(Number(item.confidence))
          ? Math.max(0, Math.min(1, Number(item.confidence)))
          : 0.7
      })).filter(item =>
        /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(item.time) &&
        Number.isInteger(item.people) &&
        item.people >= 1 &&
        item.people <= 100
      );

      return Response.json(
        { reservations },
        { status: 200, headers }
      );
    } catch (err) {
      return Response.json(
        { error: "Anfrage konnte nicht verarbeitet werden: " + String(err?.message || err) },
        { status: 400, headers }
      );
    }
  }
};
