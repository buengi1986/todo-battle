(function () {
    const anzeigen = document.querySelectorAll('[data-session-timer]');
    if (!anzeigen.length) return;
    const statusUrl = anzeigen[0].dataset.statusUrl;

    function darstellen(restsekunden) {
        const stunden = String(Math.floor(restsekunden / 3600)).padStart(2, '0');
        const minuten = String(Math.floor((restsekunden % 3600) / 60)).padStart(2, '0');
        anzeigen.forEach(element => {
            element.textContent = `Abmeldung bei Inaktivität in ${stunden}:${minuten}`;
        });
    }

    function statusPruefen() {
        fetch(statusUrl, {cache: 'no-store', credentials: 'same-origin'})
            .then(antwort => antwort.ok ? antwort.json() : Promise.reject())
            .then(daten => {
                if (!daten.angemeldet || daten.restsekunden <= 0) {
                    window.location.replace('/login?session_error=Deine+Sitzung+ist+nach+24+Stunden+ohne+Nutzung+abgelaufen.');
                    return;
                }
                darstellen(daten.restsekunden);
            })
            .catch(() => {});
    }

    statusPruefen();
    window.setInterval(statusPruefen, 60000);
}());
