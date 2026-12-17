// Baby Central kiosk ordering — public config only. NO secrets here, ever.
// Fill apiBase after deploying the backend (see README.md step 4).
window.KIOSK_CONFIG = {
  apiBase: "https://sywoefzcfpeazlfdgltk.supabase.co/functions/v1/kiosk-quote", // backend URL; function not deployed yet Dec 17, 2026
  productsUrl: "products.json",
  idleResetSeconds: 180,
  doneResetSeconds: 30,
  storeName: "Baby Central",
  storePhone: "718-372-2229"
};
