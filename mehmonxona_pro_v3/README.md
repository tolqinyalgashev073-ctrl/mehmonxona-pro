# Mehmonxona Pro v3 — Ko'p Mehmonxonali (Multi-Tenant) Platforma

Bitta katta SQLite bazada (`mehmonxona_platform.db`) bir nechta mehmonxonalarni alohida-alohida boshqarish tizimi.

## Kirish ma'lumotlari
- **Super Admin (Platforma egasi):** Login: `superadmin` | Parol: `super123`
  - Yangi mehmonxonalar qo'shish, har biriga alohida admin yaratish, adminlarni bloklash/chiqarib yuborish va istalgan mehmonxonaga kirib ko'rish huquqiga ega.
- **Oddiy Mehmonxona Admini (1-mehmonxona):** Login: `admin` | Parol: `admin123`
  - Faqat o'z mehmonxonasining xonalari, kirim-chiqimlari va Excel fayllarini ko'radi va boshqaradi. Boshqa mehmonxonalar bilan ma'lumotlari hech qachon aralashmaydi.

## Ishga tushirish
`start.bat` faylini ikki marta bosing yoki terminalda:
```bash
pip install -r requirements.txt
python app.py
```
Manzil: `http://127.0.0.1:5050`
