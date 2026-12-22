-- =====================================================================
-- Smart Community Health Camp Management System - MySQL Database Schema
-- Database: health_camp_db
-- Engine: InnoDB | Charset: utf8mb4
-- =====================================================================

CREATE DATABASE IF NOT EXISTS health_camp_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE health_camp_db;

SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS user_verifications;
DROP TABLE IF EXISTS contact_messages;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS medicine_stock_movements;
DROP TABLE IF EXISTS medicine_distributions;
DROP TABLE IF EXISTS health_records;
DROP TABLE IF EXISTS appointments;
DROP TABLE IF EXISTS medicines;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS doctors;
DROP TABLE IF EXISTS camps;
DROP TABLE IF EXISTS users;
SET FOREIGN_KEY_CHECKS = 1;

-- 1. Users & Authentication (Admin, Doctor, Staff, Patient)
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'doctor', 'staff', 'patient') NOT NULL DEFAULT 'patient',
    patient_id INT NULL,
    doctor_id INT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    email_verified TINYINT(1) NOT NULL DEFAULT 0,
    id_type VARCHAR(40) NULL,
    id_last4 VARCHAR(8) NULL,
    id_number_hash CHAR(64) NULL UNIQUE,
    id_doc_filename VARCHAR(255) NULL,
    identity_status ENUM('unverified', 'pending', 'verified', 'rejected') NOT NULL DEFAULT 'unverified',
    identity_notes VARCHAR(255) NULL,
    verified_by INT NULL,
    verified_at DATETIME NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    last_login DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Health Camps
CREATE TABLE camps (
    id INT AUTO_INCREMENT PRIMARY KEY,
    camp_code VARCHAR(30) NOT NULL UNIQUE,
    camp_name VARCHAR(150) NOT NULL,
    location VARCHAR(200) NOT NULL,
    camp_date DATE NOT NULL,
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    description TEXT,
    capacity INT NOT NULL DEFAULT 100,
    status ENUM('upcoming', 'ongoing', 'completed', 'cancelled') NOT NULL DEFAULT 'upcoming',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT chk_camp_capacity CHECK (capacity > 0),
    INDEX idx_camps_date (camp_date),
    INDEX idx_camps_status (status)
) ENGINE=InnoDB;

-- 3. Doctors
CREATE TABLE doctors (
    id INT AUTO_INCREMENT PRIMARY KEY,
    doctor_code VARCHAR(30) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    specialization VARCHAR(100) NOT NULL,
    qualification VARCHAR(120) NOT NULL,
    phone VARCHAR(25) NOT NULL,
    email VARCHAR(120) NULL,
    availability VARCHAR(120) NOT NULL DEFAULT 'Mon-Sat, 09:00-14:00',
    assigned_camp_id INT NULL,
    status ENUM('active', 'inactive') NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_doctor_camp FOREIGN KEY (assigned_camp_id) REFERENCES camps(id) ON DELETE SET NULL,
    INDEX idx_doctors_spec (specialization)
) ENGINE=InnoDB;

-- 4. Patients
CREATE TABLE patients (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_code VARCHAR(30) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    dob DATE NULL,
    age INT NOT NULL,
    gender ENUM('Male', 'Female', 'Other') NOT NULL,
    phone VARCHAR(25) NOT NULL,
    email VARCHAR(120) NULL,
    address TEXT,
    blood_group ENUM('A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-', 'Unknown') NOT NULL DEFAULT 'Unknown',
    emergency_contact VARCHAR(120) NULL,
    medical_history TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT chk_patient_age CHECK (age >= 0 AND age <= 130),
    INDEX idx_patients_name (full_name),
    INDEX idx_patients_blood (blood_group),
    INDEX idx_patients_created (created_at)
) ENGINE=InnoDB;

-- 5. Appointments
CREATE TABLE appointments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    appointment_number VARCHAR(30) NOT NULL UNIQUE,
    patient_id INT NOT NULL,
    doctor_id INT NOT NULL,
    camp_id INT NOT NULL,
    appointment_date DATE NOT NULL,
    appointment_time TIME NOT NULL,
    status ENUM('pending', 'confirmed', 'completed', 'cancelled') NOT NULL DEFAULT 'pending',
    reason VARCHAR(255) NULL,
    notes TEXT NULL,
    created_by INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_appt_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_appt_doctor FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE RESTRICT,
    CONSTRAINT fk_appt_camp FOREIGN KEY (camp_id) REFERENCES camps(id) ON DELETE CASCADE,
    CONSTRAINT fk_appt_user FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_appt_date (appointment_date),
    INDEX idx_appt_status (status),
    INDEX idx_appt_conflict (doctor_id, appointment_date, appointment_time)
) ENGINE=InnoDB;

-- 6. Digital Health Records
CREATE TABLE health_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    record_code VARCHAR(30) NOT NULL UNIQUE,
    patient_id INT NOT NULL,
    doctor_id INT NULL,
    camp_id INT NULL,
    appointment_id INT NULL,
    exam_date DATE NOT NULL,
    symptoms TEXT NOT NULL,
    diagnosis TEXT NOT NULL,
    blood_pressure VARCHAR(25) NULL,
    temperature_c DECIMAL(4,1) NULL,
    weight_kg DECIMAL(5,2) NULL,
    height_cm DECIMAL(5,1) NULL,
    prescription TEXT NULL,
    treatment_notes TEXT NULL,
    created_by INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_rec_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_rec_doctor FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE SET NULL,
    CONSTRAINT fk_rec_camp FOREIGN KEY (camp_id) REFERENCES camps(id) ON DELETE SET NULL,
    CONSTRAINT fk_rec_appt FOREIGN KEY (appointment_id) REFERENCES appointments(id) ON DELETE SET NULL,
    CONSTRAINT fk_rec_user FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_rec_exam_date (exam_date),
    INDEX idx_rec_patient (patient_id)
) ENGINE=InnoDB;

-- 7. Medicines Inventory
CREATE TABLE medicines (
    id INT AUTO_INCREMENT PRIMARY KEY,
    medicine_code VARCHAR(30) NOT NULL UNIQUE,
    name VARCHAR(150) NOT NULL,
    category VARCHAR(80) NOT NULL,
    manufacturer VARCHAR(120) NOT NULL,
    batch_number VARCHAR(60) NOT NULL UNIQUE,
    expiry_date DATE NOT NULL,
    quantity_in_stock INT NOT NULL DEFAULT 0,
    min_stock_level INT NOT NULL DEFAULT 25,
    unit VARCHAR(30) NOT NULL DEFAULT 'tablets',
    unit_price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT chk_med_qty CHECK (quantity_in_stock >= 0),
    CONSTRAINT chk_med_min CHECK (min_stock_level >= 0),
    CONSTRAINT chk_med_price CHECK (unit_price >= 0),
    INDEX idx_med_expiry (expiry_date),
    INDEX idx_med_category (category)
) ENGINE=InnoDB;

-- 8. Medicine Distribution to Patients
CREATE TABLE medicine_distributions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    distribution_code VARCHAR(30) NOT NULL UNIQUE,
    medicine_id INT NOT NULL,
    patient_id INT NOT NULL,
    camp_id INT NULL,
    health_record_id INT NULL,
    quantity_issued INT NOT NULL,
    unit_price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    total_amount DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    notes VARCHAR(255) NULL,
    distributed_by INT NULL,
    distributed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_dist_qty CHECK (quantity_issued > 0),
    CONSTRAINT fk_dist_med FOREIGN KEY (medicine_id) REFERENCES medicines(id) ON DELETE RESTRICT,
    CONSTRAINT fk_dist_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_dist_camp FOREIGN KEY (camp_id) REFERENCES camps(id) ON DELETE SET NULL,
    CONSTRAINT fk_dist_record FOREIGN KEY (health_record_id) REFERENCES health_records(id) ON DELETE SET NULL,
    CONSTRAINT fk_dist_user FOREIGN KEY (distributed_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_dist_date (distributed_at)
) ENGINE=InnoDB;

-- 9. Medicine Stock Movement Ledger (Stock-In / Stock-Out / Distribution)
CREATE TABLE medicine_stock_movements (
    id INT AUTO_INCREMENT PRIMARY KEY,
    medicine_id INT NOT NULL,
    movement_type ENUM('stock_in', 'stock_out', 'distribution') NOT NULL,
    quantity INT NOT NULL,
    previous_stock INT NOT NULL,
    new_stock INT NOT NULL,
    reason VARCHAR(255) NULL,
    performed_by INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_move_med FOREIGN KEY (medicine_id) REFERENCES medicines(id) ON DELETE CASCADE,
    CONSTRAINT fk_move_user FOREIGN KEY (performed_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_move_created (created_at)
) ENGINE=InnoDB;

-- 10. Security & Clinical Audit Logs
CREATE TABLE audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    user_name VARCHAR(120) NOT NULL,
    action VARCHAR(80) NOT NULL,
    entity_type VARCHAR(60) NOT NULL,
    entity_id VARCHAR(60) NULL,
    details TEXT NULL,
    ip_address VARCHAR(45) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_audit_action (action),
    INDEX idx_audit_created (created_at)
) ENGINE=InnoDB;

-- 11. Public Contact Messages (Landing Page)
CREATE TABLE contact_messages (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(120) NOT NULL,
    phone VARCHAR(25) NULL,
    subject VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 12. User OTP & Email Identity Verification Codes
CREATE TABLE user_verifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    purpose ENUM('email_verify', 'login_otp') NOT NULL DEFAULT 'email_verify',
    otp_hash CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    used_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_verify_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_verify_user_purpose (user_id, purpose)
) ENGINE=InnoDB;

-- =====================================================================
-- SAMPLE DATA (Educational Demonstration Only)
-- Sample login accounts (rotate or recreate via create_admin.py):
--   Admin  : admin@healthcamp.org   / Admin@123   (via /admin/login)
--   Staff  : staff@healthcamp.org   / Staff@123   (via /admin/login)
--   Doctor : doctor@healthcamp.org  / Doctor@123  (via /login)
--   Patient: patient@healthcamp.org / Patient@123 (via /login)
-- =====================================================================

INSERT INTO users (full_name, email, password_hash, role, doctor_id, patient_id, is_active, email_verified, identity_status, id_type, id_last4, verified_at) VALUES
('System Administrator', 'admin@healthcamp.org', 'pbkdf2:sha256:1000000$h3a6Q1ZQKqRhXFVR$e3ff139bfcf0223046d263b874baaa1e1e5c18f66a5d64ad73395446bce197c3', 'admin', NULL, NULL, 1, 1, 'verified', 'Employee ID', '0001', NOW()),
('Dr. Ananya Rao', 'doctor@healthcamp.org', 'pbkdf2:sha256:1000000$lvnCIlQnIXbv3T5y$1a462c8feb27c1c35e2241acdfe6e9bbeb1f9c8ed45025e91c772e561ce3bc9f', 'doctor', 1, NULL, 1, 1, 'verified', 'Medical Council Reg ID', '4821', NOW()),
('Priya Menon (Coordinator)', 'staff@healthcamp.org', 'pbkdf2:sha256:1000000$mpsAKJaopb6H1QWL$713b86b49af0b4d22821d28c376368a84e4ce6b583f344e0aad6173c20d81800', 'staff', NULL, NULL, 1, 1, 'verified', 'Staff ID', '0103', NOW()),
('Ramesh Gowda', 'patient@healthcamp.org', 'pbkdf2:sha256:1000000$f5TxpHjaOaJBUAK5$a39933ecaac270ec091a54c62a9df8ddbc0d97c055af13519329d19107fc44fb', 'patient', NULL, 1, 1, 0, 'unverified', NULL, NULL, NULL);

-- Health Camps (spanning past 6 months through upcoming months)
INSERT INTO camps (camp_code, camp_name, location, camp_date, start_time, end_time, description, capacity, status) VALUES
('CMP-2026-001', 'Summer Hydration & General Checkup', 'Indiranagar Civic Center', '2026-07-18', '09:00:00', '14:00:00', 'General outpatient screening, fever triage, and ORS distribution for families.', 120, 'completed'),
('CMP-2026-002', 'Monsoon Pediatric & Immunization Drive', 'Jayanagar Primary School', '2026-08-22', '08:30:00', '13:30:00', 'Child wellness checks, nutrition counseling, and preventive care.', 100, 'completed'),
('CMP-2026-003', 'Senior Citizen Cardiac & BP Camp', 'Malleshwaram Community Hall', '2026-09-19', '09:00:00', '15:00:00', 'Blood pressure monitoring, ECG screening, and hypertension follow-up.', 140, 'completed'),
('CMP-2026-004', 'Women Wellness & Anemia Screening', 'Koramangala Ward Office', '2026-10-17', '09:30:00', '14:30:00', 'Hemoglobin checks, maternal health guidance, and iron supplement distribution.', 110, 'completed'),
('CMP-2026-005', 'World Diabetes Day Screening Camp', 'Whitefield Tech Park Annex', '2026-11-14', '08:00:00', '14:00:00', 'Fasting glucose, BMI evaluation, and lifestyle counseling.', 160, 'completed'),
('CMP-2026-006', 'Winter Respiratory & Vision Camp', 'Bharathinagar Community Hall', '2026-12-28', '09:00:00', '15:00:00', 'Lung auscultation, vision acuity tests, and free essential medicines.', 150, 'upcoming'),
('CMP-2027-001', 'New Year Mega Multi-Specialty Camp', 'Hebbal Public Grounds', '2027-01-16', '08:30:00', '16:00:00', 'Comprehensive screening with general medicine, pediatrics, cardiology, and dental care.', 250, 'upcoming'),
('CMP-2027-002', 'Rural Outreach Dental & Eye Camp', 'Yelahanka Old Town Hall', '2027-02-06', '09:00:00', '14:30:00', 'Preventive dental checkups, cataract screening, and spectacle referrals.', 130, 'upcoming');

-- Doctors
INSERT INTO doctors (doctor_code, full_name, specialization, qualification, phone, email, availability, assigned_camp_id, status) VALUES
('DOC-1001', 'Dr. Ananya Rao', 'General Medicine', 'MBBS, MD (Internal Med)', '9845011101', 'ananya.rao@healthcamp.org', 'Mon-Sat, 09:00-15:00', 6, 'active'),
('DOC-1002', 'Dr. Karthik Nair', 'Pediatrics', 'MBBS, DCH', '9845011102', 'karthik.nair@healthcamp.org', 'Tue-Sun, 08:30-14:00', 7, 'active'),
('DOC-1003', 'Dr. Meera Kulkarni', 'Cardiology', 'MBBS, DM (Cardiology)', '9845011103', 'meera.k@healthcamp.org', 'Wed-Sat, 09:00-14:30', 6, 'active'),
('DOC-1004', 'Dr. Rajeshwar Shetty', 'Ophthalmology', 'MBBS, MS (Ophth)', '9845011104', 'rajeshwar.s@healthcamp.org', 'Mon-Fri, 09:30-15:00', 8, 'active'),
('DOC-1005', 'Dr. Farah Siddiqui', 'Gynecology', 'MBBS, MD (OBG)', '9845011105', 'farah.s@healthcamp.org', 'Mon-Sat, 10:00-16:00', 7, 'active'),
('DOC-1006', 'Dr. Vikram Deshmukh', 'Pulmonology', 'MBBS, DTCD, DNB', '9845011106', 'vikram.d@healthcamp.org', 'Thu-Sun, 09:00-14:00', 6, 'active');

-- Patients (distributed across recent months for realistic trend charts)
INSERT INTO patients (patient_code, full_name, dob, age, gender, phone, email, address, blood_group, emergency_contact, medical_history, created_at) VALUES
('PAT-1001', 'Ramesh Gowda', '1972-04-12', 54, 'Male', '9900112201', 'ramesh.g@example.com', '14, 2nd Cross, Bharathinagar, Bengaluru', 'O+', 'Suresh Gowda (9900112299)', 'Essential hypertension since 2021; no known drug allergies.', '2026-07-10 10:15:00'),
('PAT-1002', 'Lakshmi Devi', '1988-09-25', 38, 'Female', '9900112202', 'lakshmi.d@example.com', '82, Cox Town Main Road, Bengaluru', 'A+', 'Mohan Rao (9900112288)', 'Mild iron-deficiency anemia; responds well to supplements.', '2026-07-22 11:30:00'),
('PAT-1003', 'Arjun Verma', '2014-02-18', 12, 'Male', '9900112203', 'verma.family@example.com', '23, Frazer Town, Bengaluru', 'B+', 'Deepak Verma (9900112277)', 'Seasonal allergic rhinitis; up to date on immunizations.', '2026-08-05 09:45:00'),
('PAT-1004', 'Savithri Narayanan', '1959-11-03', 67, 'Female', '9900112204', 'savithri.n@example.com', '5, Malleshwaram 8th Cross, Bengaluru', 'AB+', 'Kavitha N (9900112266)', 'Type 2 diabetes mellitus and osteoarthritis of knees.', '2026-08-19 14:20:00'),
('PAT-1005', 'Imran Khan', '1983-06-30', 43, 'Male', '9900112205', 'imran.k@example.com', '41, Shivajinagar, Bengaluru', 'O-', 'Ayesha Khan (9900112255)', 'No chronic conditions; occasional migraine.', '2026-09-09 10:05:00'),
('PAT-1006', 'Neha Kulkarni', '1995-01-14', 31, 'Female', '9900112206', 'neha.k@example.com', '19, Koramangala 4th Block, Bengaluru', 'B-', 'Rohan Kulkarni (9900112244)', 'Hypothyroidism managed with levothyroxine.', '2026-09-24 12:10:00'),
('PAT-1007', 'Manjunath Hegde', '1966-08-08', 60, 'Male', '9900112207', 'manjunath.h@example.com', '77, Jayanagar 3rd Block, Bengaluru', 'A+', 'Suma Hegde (9900112233)', 'Borderline hyperlipidemia; ex-smoker.', '2026-10-12 09:50:00'),
('PAT-1008', 'Divya Thomas', '2001-03-22', 25, 'Female', '9900112208', 'divya.t@example.com', '104, Whitefield Palm Ave, Bengaluru', 'O+', 'Jacob Thomas (9900112222)', 'Mild childhood asthma; currently asymptomatic.', '2026-10-28 15:40:00'),
('PAT-1009', 'Sanjay Patil', '1979-12-01', 47, 'Male', '9900112209', 'sanjay.p@example.com', '31, Hebbal Kempapura, Bengaluru', 'B+', 'Anita Patil (9900112211)', 'Pre-diabetes diagnosed at screening camp.', '2026-11-11 08:30:00'),
('PAT-1010', 'Rekha Joshi', '1990-07-17', 36, 'Female', '9900112210', 'rekha.j@example.com', '62, Yelahanka New Town, Bengaluru', 'A-', 'Prakash Joshi (9900112200)', 'No known chronic illness; healthy adult.', '2026-11-26 11:00:00'),
('PAT-1011', 'Karthikeya Reddy', '2018-05-09', 8, 'Male', '9900112211', 'reddy.home@example.com', '9, Indiranagar 100ft Rd, Bengaluru', 'O+', 'Sunitha Reddy (9900112311)', 'No significant past medical history.', '2026-12-08 10:25:00'),
('PAT-1012', 'Meenakshi Sundaram', '1954-10-29', 72, 'Female', '9900112212', 'meenakshi.s@example.com', '12, Ulsoor Lake Rd, Bengaluru', 'AB-', 'Venkat S (9900112312)', 'Hypertension and early cataract right eye.', '2026-12-18 09:15:00');

-- Appointments
INSERT INTO appointments (appointment_number, patient_id, doctor_id, camp_id, appointment_date, appointment_time, status, reason, notes, created_by) VALUES
('APT-2026-0001', 1, 3, 3, '2026-09-19', '09:30:00', 'completed', 'Routine blood pressure & cardiac review', 'Follow-up after lifestyle change', 1),
('APT-2026-0002', 2, 5, 4, '2026-10-17', '10:00:00', 'completed', 'Anemia & fatigue screening', 'Lab sample advised', 3),
('APT-2026-0003', 3, 2, 2, '2026-08-22', '09:00:00', 'completed', 'Annual pediatric wellness check', 'Growth chart normal', 3),
('APT-2026-0004', 4, 3, 3, '2026-09-19', '10:30:00', 'completed', 'High blood pressure & knee pain', 'Adjusted antihypertensive dose', 1),
('APT-2026-0005', 5, 1, 1, '2026-07-18', '10:00:00', 'completed', 'Headache & dehydration checkup', 'Advised ORS and rest', 3),
('APT-2026-0006', 6, 5, 4, '2026-10-17', '11:00:00', 'completed', 'Thyroid & women wellness consultation', 'Continue current medication', 3),
('APT-2026-0007', 7, 1, 5, '2026-11-14', '09:00:00', 'completed', 'Fasting blood sugar & lipid evaluation', 'Dietary counseling provided', 3),
('APT-2026-0008', 9, 1, 5, '2026-11-14', '10:15:00', 'completed', 'Diabetes risk screening', 'HbA1c follow-up recommended', 1),
('APT-2026-0009', 1, 3, 6, '2026-12-28', '09:30:00', 'confirmed', 'Quarterly cardiac follow-up', 'Bring previous prescription', 1),
('APT-2026-0010', 8, 6, 6, '2026-12-28', '10:00:00', 'confirmed', 'Seasonal cough & breathlessness check', 'History of mild asthma', 3),
('APT-2026-0011', 12, 4, 8, '2027-02-06', '09:30:00', 'pending', 'Vision acuity & cataract evaluation', 'Needs escort from family', 3),
('APT-2026-0012', 11, 2, 7, '2027-01-16', '09:00:00', 'pending', 'Routine child checkup & nutrition advice', '', 3),
('APT-2026-0013', 10, 1, 6, '2026-12-28', '11:00:00', 'cancelled', 'General fever consultation', 'Patient recovered and cancelled', 3);

-- Digital Health Records
INSERT INTO health_records (record_code, patient_id, doctor_id, camp_id, appointment_id, exam_date, symptoms, diagnosis, blood_pressure, temperature_c, weight_kg, height_cm, prescription, treatment_notes, created_by) VALUES
('REC-2026-0001', 1, 3, 3, 1, '2026-09-19', 'Occasional morning dizziness and mild headache', 'Stage 1 Essential Hypertension', '142/92', 36.7, 76.50, 171.0, 'Amlodipine 5mg OD after breakfast for 30 days', 'Reduce dietary sodium, daily 30-min walk, recheck BP in 4 weeks.', 2),
('REC-2026-0002', 2, 5, 4, 2, '2026-10-17', 'General fatigue and exertional tiredness', 'Mild Iron Deficiency Anemia', '112/74', 36.8, 56.20, 159.0, 'Ferrous Sulfate + Folic Acid OD for 60 days', 'Increase green leafy vegetables and vitamin C intake.', 2),
('REC-2026-0003', 3, 2, 2, 3, '2026-08-22', 'Occasional sneezing in early mornings', 'Allergic Rhinitis (Mild)', '100/66', 36.6, 36.40, 145.0, 'Cetirizine 5mg SOS at bedtime', 'Avoid dust exposure; growth milestones on track.', 2),
('REC-2026-0004', 4, 3, 3, 4, '2026-09-19', 'Mild ankle swelling and intermittent palpitations', 'Hypertension with T2DM', '148/90', 36.9, 64.00, 155.0, 'Amlodipine 5mg OD; Metformin 500mg BD with meals', 'Monitor fasting glucose weekly; advised low-impact exercise.', 2),
('REC-2026-0005', 5, 1, 1, 5, '2026-07-18', 'Throbbing headache, weakness after outdoor work', 'Mild Dehydration', '118/78', 37.2, 72.00, 175.0, 'ORS sachets TID for 2 days; Paracetamol 500mg SOS', 'Ensure 3L fluid intake daily during summer heat.', 2),
('REC-2026-0006', 7, 1, 5, 7, '2026-11-14', 'Asymptomatic routine screening', 'Borderline Dyslipidemia', '132/84', 36.6, 79.80, 169.0, 'Lifestyle modification; Omega-3 dietary advice', 'Repeat fasting lipid profile in 3 months.', 2),
('REC-2026-0007', 9, 1, 5, 8, '2026-11-14', 'Mild increased thirst and afternoon drowsiness', 'Pre-diabetes (IFG)', '128/82', 36.7, 83.40, 174.0, 'Structured diet and exercise regimen', 'Schedule HbA1c test; follow-up at next camp.', 2);

-- Medicines Inventory (includes low-stock and expired items to showcase real alerts)
INSERT INTO medicines (medicine_code, name, category, manufacturer, batch_number, expiry_date, quantity_in_stock, min_stock_level, unit, unit_price) VALUES
('MED-1001', 'Paracetamol 500mg', 'Analgesic', 'Cipla Ltd', 'PCM-2026A', '2028-04-30', 420, 80, 'tablets', 2.50),
('MED-1002', 'ORS Electrolyte Sachet', 'Hydration', 'Dr. Reddy''s', 'ORS-2026B', '2027-11-15', 160, 40, 'packets', 18.00),
('MED-1003', 'Amlodipine 5mg', 'Antihypertensive', 'Sun Pharma', 'AML-2026C', '2027-12-31', 28, 50, 'tablets', 6.00),
('MED-1004', 'Metformin 500mg', 'Antidiabetic', 'USV Pvt Ltd', 'MET-2026D', '2028-02-28', 240, 60, 'tablets', 4.50),
('MED-1005', 'Ferrous Sulfate + Folic Acid', 'Supplement', 'Lupin Ltd', 'FSF-2026E', '2027-09-30', 35, 45, 'tablets', 3.20),
('MED-1006', 'Cetirizine 10mg', 'Antihistamine', 'Glenmark', 'CTZ-2026F', '2028-01-31', 180, 40, 'tablets', 3.00),
('MED-1007', 'Amoxicillin 500mg', 'Antibiotic', 'Alkem Labs', 'AMX-2025Z', '2026-10-15', 45, 30, 'capsules', 9.50),
('MED-1008', 'Vitamin D3 60000 IU', 'Supplement', 'Abbott India', 'VD3-2026G', '2028-06-30', 95, 25, 'sachets', 35.00),
('MED-1009', 'Salbutamol Inhaler 100mcg', 'Respiratory', 'Cipla Ltd', 'SLB-2026H', '2027-08-31', 12, 15, 'inhalers', 145.00),
('MED-1010', 'Azithromycin 500mg', 'Antibiotic', 'Torrent Pharma', 'AZM-2026K', '2027-10-31', 110, 30, 'tablets', 19.50);

-- Medicine Distributions
INSERT INTO medicine_distributions (distribution_code, medicine_id, patient_id, camp_id, health_record_id, quantity_issued, unit_price, total_amount, notes, distributed_by, distributed_at) VALUES
('DST-2026-0001', 3, 1, 3, 1, 30, 6.00, 180.00, '30-day hypertension course', 2, '2026-09-19 11:20:00'),
('DST-2026-0002', 5, 2, 4, 2, 30, 3.20, 96.00, 'Monthly iron supplement pack', 3, '2026-10-17 12:15:00'),
('DST-2026-0003', 6, 3, 2, 3, 10, 3.00, 30.00, 'SOS allergic rhinitis relief', 3, '2026-08-22 10:40:00'),
('DST-2026-0004', 4, 4, 3, 4, 60, 4.50, 270.00, '30-day BD metformin course', 2, '2026-09-19 12:05:00'),
('DST-2026-0005', 2, 5, 1, 5, 6, 18.00, 108.00, 'Hydration therapy sachets', 3, '2026-07-18 11:00:00'),
('DST-2026-0006', 1, 5, 1, 5, 10, 2.50, 25.00, 'Fever/headache SOS', 3, '2026-07-18 11:02:00'),
('DST-2026-0007', 8, 7, 5, 6, 4, 35.00, 140.00, 'Weekly Vitamin D3 regimen', 1, '2026-11-14 11:30:00');

-- Stock Movement Ledger
INSERT INTO medicine_stock_movements (medicine_id, movement_type, quantity, previous_stock, new_stock, reason, performed_by, created_at) VALUES
(1, 'stock_in', 430, 0, 430, 'Initial camp batch receipt', 1, '2026-07-01 09:00:00'),
(1, 'distribution', 10, 430, 420, 'Issued to PAT-1005 (DST-2026-0006)', 3, '2026-07-18 11:02:00'),
(2, 'stock_in', 166, 0, 166, 'Monsoon camp supply', 1, '2026-07-01 09:05:00'),
(2, 'distribution', 6, 166, 160, 'Issued to PAT-1005 (DST-2026-0005)', 3, '2026-07-18 11:00:00'),
(3, 'stock_in', 58, 0, 58, 'Cardiac camp stock', 1, '2026-09-01 09:00:00'),
(3, 'distribution', 30, 58, 28, 'Issued to PAT-1001 (DST-2026-0001)', 2, '2026-09-19 11:20:00'),
(4, 'stock_in', 300, 0, 300, 'Quarterly diabetes supply', 1, '2026-09-01 09:15:00'),
(4, 'distribution', 60, 300, 240, 'Issued to PAT-1004 (DST-2026-0004)', 2, '2026-09-19 12:05:00'),
(5, 'stock_in', 65, 0, 65, 'Women wellness supply', 1, '2026-10-01 10:00:00'),
(5, 'distribution', 30, 65, 35, 'Issued to PAT-1002 (DST-2026-0002)', 3, '2026-10-17 12:15:00');

-- Initial Audit Logs
INSERT INTO audit_logs (user_id, user_name, action, entity_type, entity_id, details, ip_address, created_at) VALUES
(1, 'System Administrator', 'SYSTEM_SEED', 'database', 'health_camp_db', 'Initialized relational schema with demonstration dataset.', '127.0.0.1', '2026-07-01 08:30:00'),
(2, 'Dr. Ananya Rao', 'CREATE_RECORD', 'health_record', 'REC-2026-0001', 'Recorded cardiac examination for PAT-1001.', '127.0.0.1', '2026-09-19 11:15:00'),
(2, 'Dr. Ananya Rao', 'DISTRIBUTE_MEDICINE', 'medicine_distribution', 'DST-2026-0001', 'Issued 30 tablets of Amlodipine 5mg to PAT-1001.', '127.0.0.1', '2026-09-19 11:20:00');
