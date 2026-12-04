// Rend les PNG du logo et les écrans de lancement iPhone à partir des SVG d'app/static/marque.
// Usage : node outils/rendre-marque.cjs <dossier du projet>   (playwright-core requis, voir ~/outils-captures)
const { chromium } = require('playwright-core');
const fs = require('fs'), path = require('path');
const RACINE = path.resolve(process.argv[2] || '.'), M = path.join(RACINE, 'app/static/marque'), A = path.join(RACINE, 'app/static/appli');
const svg = (n) => fs.readFileSync(path.join(M, n), 'utf8');
// Appareils iPhone (largeur, hauteur en points CSS, densité) pour les écrans de lancement
const APPAREILS = [[440, 956, 3], [402, 874, 3], [420, 912, 3], [430, 932, 3], [393, 852, 3], [428, 926, 3], [390, 844, 3],
  [375, 812, 3], [414, 896, 3], [414, 896, 2], [375, 667, 2], [360, 780, 3]];
const FOND = 'radial-gradient(120% 60% at 0% 0%, #d6f5e3, transparent 60%), radial-gradient(120% 60% at 100% 100%, #e6defc, transparent 60%), #f6f7f9';
(async () => {
  const b = await chromium.launch({ executablePath: process.env.CHROME, args: ['--no-sandbox'] });
  const rendre = async (fichier, html, w, h, dpr = 1, transparent = false) => {
    const p = await (await b.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: dpr })).newPage();
    await p.setContent(`<!doctype html><html><body style="margin:0;width:${w}px;height:${h}px;overflow:hidden">${html}</body></html>`);
    await p.screenshot({ path: fichier, omitBackground: transparent }); await p.close();
  };
  const img = (n, t) => svg(n).replace('<svg ', `<svg width="${t}" height="${t}" style="display:block" `);
  for (const [n, t, src, tr] of [['icone-180.png', 180, 'icone-pleine.svg'], ['icone-192.png', 192, 'icone.svg', 1], ['icone-512.png', 512, 'icone.svg', 1],
    ['icone-masquable-512.png', 512, 'icone-masquable.svg'], ['icone-1024.png', 1024, 'icone-pleine.svg'], ['favicon-32.png', 32, 'favicon.svg', 1]])
    await rendre(path.join(A, n), img(src, t), t, t, 1, !!tr);
  fs.mkdirSync(path.join(A, 'lancement'), { recursive: true });
  for (const [w, h, d] of APPAREILS)
    await rendre(path.join(A, 'lancement', `${w * d}x${h * d}.png`),
      `<div style="width:${w}px;height:${h}px;background:${FOND};display:grid;place-items:center">${img('icone.svg', 132).replace('style="display:block"', 'style="display:block;filter:drop-shadow(0 14px 26px rgba(30,140,70,.28))"')}</div>`, w, h, d);
  fs.writeFileSync(path.join(A, 'lancement', 'appareils.json'), JSON.stringify(APPAREILS));
  await b.close(); console.log('ok');
})();
