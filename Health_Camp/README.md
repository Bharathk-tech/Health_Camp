# Smart Community Health Camp Management System

A full-stack healthcare management web application built with **Python Flask**, **MySQL**, **Bootstrap 5**, **Font Awesome**, and **Chart.js**. Designed for coordinating community medical camps, patient profiles, specialist doctors, conflict-free appointments, confidential digital health records, expiry-safe medicine inventory/distribution, and printable/CSV analytics reports.

> **Educational Project Notice:** This application is built for educational and demonstration purposes. See the **Before Real-World Clinical Deployment** section at the bottom of this guide before using with live patient health data.

---

## 1. Architecture & Tech Stack

- **Backend:** Python Flask 3.1 (`app.py`, `config.py`, `create_admin.py`)
- **Database:** MySQL 8+ with InnoDB foreign keys (`database.sql`, `mysql-connector-python`)
- **Frontend:** HTML5, CSS3 (`static/css/style.css`), Vanilla JavaScript (`static/js/app.js`)
- **UI Framework:** Bootstrap 5.3, Font Awesome 6.5, Google Fonts (`Plus Jakarta Sans` & `Inter`)
- **Charts:** Chart.js 4.4 (all charts populated dynamically from MySQL)
- **Security:** PBKDF2-SHA256 password hashing, Flask session security (`HttpOnly`, `SameSite=Lax`), custom CSRF protection (`secrets` + `hmac.compare_digest`), parameterized SQL queries, role-based access control (RBAC), CSV formula-injection protection, atomic inventory transactions (`SELECT ... FOR UPDATE`), and audit logging.

---

## 2. Project Folder Structure

```text
Health_Camp/
├── app.py                     # Main Flask server, all routes, RBAC, CSRF, CSV exports
├── config.py                  # Environment-based configuration loader
├── database.sql               # Complete MySQL schema (11 tables) + rich sample data
├── create_admin.py            # Secure CLI script to create or reset accounts
├── requirements.txt           # Python package dependencies
├── .env.example               # Template environment config
├── .env                       # Local environment config (do not commit)
├── README.md                  # Setup, VS Code run guide & testing checklist
├── templates/
│   ├── base.html              # Authenticated sidebar & topbar layout
│   ├── home.html              # Public landing page
│   ├── login.html             # Split-screen authentication page
│   ├── dashboard.html         # Dynamic KPI dashboard & Chart.js analytics
│   ├── patients.html          # Patient directory & search/filter
│   ├── patient_form.html      # Add / Edit patient form
│   ├── patient_profile.html   # Full patient profile & printable history
│   ├── doctors.html           # Doctor directory & camp assignment
│   ├── camps.html             # Health camp scheduling & capacity tracker
│   ├── appointments.html      # Appointment booking & conflict checks
│   ├── records.html           # Digital health records & printable Rx report
│   ├── medicines.html         # Inventory, stock-in/out & alerts
│   ├── medicine_distribution.html # Expiry-safe patient dispensing
│   ├── reports.html           # Date-filtered reports, charts, Print & CSV
│   ├── users.html             # Admin users, audit logs & contact inbox
│   └── error.html             # Friendly 403 / 404 / 500 / 503 error screen
└── static/
    ├── css/style.css          # Custom healthcare design system & print CSS
    ├── js/app.js              # Sidebar, CSRF/modal wiring, DOB-age calc, print helper
    └── images/
        ├── hero-camp.jpg      # Landing & login hero banner
        └── about-camp.jpg     # About section clinical photo
```

---

## 3. Database Relationships (`database.sql`)

| Table | Purpose & Key Relationships |
| --- | --- |
| `users` | Login accounts (`admin`, `doctor`, `staff`) with PBKDF2-SHA256 hashes |
| `camps` | Health camp schedules, capacities, and statuses |
| `doctors` | Doctor profiles; `assigned_camp_id` → `camps.id` (`ON DELETE SET NULL`) |
| `patients` | Patient demographics, blood group, emergency contact, medical history |
| `appointments` | Links `patient_id` → `patients.id`, `doctor_id` → `doctors.id`, `camp_id` → `camps.id` |
| `health_records` | Clinical exams linking patient, doctor, camp, and optional appointment |
| `medicines` | Batch-level pharmacy inventory with expiry, min stock threshold, and price |
| `medicine_distributions` | Dispensed items linking medicine, patient, camp, record, and issuing user |
| `medicine_stock_movements` | Immutable ledger for every `stock_in`, `stock_out`, and `distribution` |
| `audit_logs` | Tracks login/logout, clinical edits, stock changes, deletions, and CSV exports |
| `contact_messages` | Stores inquiries submitted via the public landing page Contact form |

---

## 4. Installation & MySQL Configuration

1. **Install Python dependencies** (inside your `.venv` virtual environment):
   ```powershell
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```
2. **Ensure MySQL Server is running** locally on port `3306`.
3. **Import `database.sql`** into MySQL:
   - Using MySQL Workbench: Open `database.sql` and click **Execute (lightning icon)**.
   - Or using MySQL CLI:
     ```powershell
     mysql -u root -p < database.sql
     ```
4. **Configure `.env`** (copy from `.env.example` if needed):
   ```env
   SECRET_KEY=replace-with-a-long-random-secret-key
   FLASK_DEBUG=true
   SESSION_COOKIE_SECURE=false
   MYSQL_HOST=localhost
   MYSQL_PORT=3306
   MYSQL_USER=root
   MYSQL_PASSWORD=your_mysql_password
   MYSQL_DATABASE=health_camp_db
   ```
5. **(Optional) Create or reset an admin account securely**:
   ```powershell
   python create_admin.py
   ```

---

## 5. How to Run in VS Code

1. Open the `Health_Camp` folder in VS Code.
2. Select the `.venv` Python interpreter (`Ctrl+Shift+P` → **Python: Select Interpreter** → `.venv\Scripts\python.exe`).
3. Open a new terminal in VS Code (`Ctrl+`` `) and run:
   ```powershell
   python app.py
   ```
4. Open your browser to: **http://127.0.0.1:5000**

---

## 6. Sample Test Accounts (Educational Demo Only)

Created by `database.sql` (you can rotate or create new accounts anytime with `python create_admin.py`):

| Role | Email | Password | Permissions |
| --- | --- | --- | --- |
| **Admin** | `admin@healthcamp.org` | `Admin@123` | Full access including deletions, Users & Audit Logs |
| **Doctor** | `doctor@healthcamp.org` | `Doctor@123` | Patients, Appointments, Health Records (full), Distribution, Reports |
| **Staff** | `staff@healthcamp.org` | `Staff@123` | Patients, Camps, Appointments, Inventory Stock-In/Out, Read-only Records |

---

## 7. Module-by-Module Testing Checklist

1. **Landing Page (`/`):** Verify hero image, live stats strip, upcoming camps, and submit a message via the Contact form; confirm it appears under Admin → Users & Audit Logs → Public Contact Inquiries.
2. **Authentication (`/login`, `/logout`):** Try wrong password (shows error), login as Admin/Doctor/Staff, verify protected routes redirect when logged out, sign out securely.
3. **Dashboard (`/dashboard`):** Confirm KPI counts match MySQL, Chart.js graphs render, low-stock & expired alert banner shows seeded items (`Amlodipine 5mg` low stock, `Amoxicillin 500mg` expired).
4. **Patients (`/patients`):** Register a new patient (auto-generates `PAT-XXXX`, DOB updates Age), edit details, filter by blood group/gender, open Patient Profile, print profile, delete as Admin.
5. **Doctors (`/doctors`):** Add a doctor assigned to a camp, search/filter by specialization, edit availability, verify deleting a doctor with existing appointments is safely blocked.
6. **Health Camps (`/camps`):** Create a camp, test invalid time range (`end_time <= start_time`), filter by status tabs, verify capacity progress bars update with appointments.
7. **Appointments (`/appointments`):** Book an appointment, try double-booking the same doctor at the exact same date/time (blocked!), confirm/complete/cancel statuses, search and export CSV.
8. **Digital Health Records (`/records`):** As Doctor/Admin create a clinical record with vitals and Rx; verify Staff sees read-only notice; click Print icon for clean clinical report print view.
9. **Medicine Inventory (`/medicines`):** Add a new batch, perform Stock-In and Stock-Out (verify Stock-Out exceeding stock is blocked), filter by `Low Stock` and `Expired`, inspect Recent Stock Movements ledger.
10. **Medicine Distribution (`/medicine-distribution`):** Confirm expired `Amoxicillin 500mg` appears under Blocked Expired Batches and cannot be issued; dispense valid medicine and verify stock automatically decreases.
11. **Reports & Analytics (`/reports`):** Switch across all 7 report tabs, apply date filters, print report, and click **Export CSV** (verify opens cleanly in Excel).
12. **Users & Audit Logs (`/users`):** Admin-only; verify Doctor/Staff receive `403 Access Restricted`. Create a user, reset password, toggle active status, inspect audit trail.

---

## 8. Before Real-World Clinical Deployment

Before using this system for live patient care outside an educational demo, add:
- **HTTPS / TLS** everywhere and set `SESSION_COOKIE_SECURE=true` and `FLASK_DEBUG=false`.
- **Production WSGI server** (e.g., Gunicorn or Waitress behind Nginx) instead of Flask's development server.
- **Database encryption at rest**, automated encrypted backups, and least-privilege MySQL user accounts (never `root`).
- **Strong secret management**, password rotation, account lockout / rate limiting (e.g., `Flask-Limiter`), and MFA for clinical staff.
- **Regulatory compliance** review (e.g., HIPAA / DISHA / DPDP Act) including patient consent tracking, retention policies, and formal audit immutability.
- **Remove all seeded demo credentials** from `database.sql` and provision accounts solely via `create_admin.py` or SSO.
