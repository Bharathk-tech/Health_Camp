CREATE DATABASE IF NOT EXISTS health_camp_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE health_camp_db;

-- 1. Users & Authentication (Admin, Staff, Doctor)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'staff', 'doctor') NOT NULL DEFAULT 'staff',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Doctors
CREATE TABLE IF NOT EXISTS doctors (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    specialization VARCHAR(100) NOT NULL,
    phone VARCHAR(25) NOT NULL,
    email VARCHAR(120),
    qualification VARCHAR(120),
    status ENUM('active', 'inactive') NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. Patients
CREATE TABLE IF NOT EXISTS patients (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_code VARCHAR(30) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    age INT NOT NULL,
    gender ENUM('Male', 'Female', 'Other') NOT NULL,
    phone VARCHAR(25) NOT NULL,
    blood_group VARCHAR(10),
    address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 4. Health Camps
CREATE TABLE IF NOT EXISTS health_camps (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(150) NOT NULL,
    location VARCHAR(200) NOT NULL,
    camp_date DATE NOT NULL,
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    lead_doctor_id INT,
    capacity INT NOT NULL DEFAULT 100,
    status ENUM('scheduled', 'ongoing', 'completed', 'cancelled') NOT NULL DEFAULT 'scheduled',
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_camp_doctor FOREIGN KEY (lead_doctor_id) REFERENCES doctors(id) ON DELETE SET NULL
);

-- 5. Appointments
CREATE TABLE IF NOT EXISTS appointments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    camp_id INT NOT NULL,
    patient_id INT NOT NULL,
    doctor_id INT,
    token_number INT NOT NULL,
    appointment_date DATE NOT NULL,
    status ENUM('booked', 'checked_in', 'completed', 'cancelled') NOT NULL DEFAULT 'booked',
    reason VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_appt_camp FOREIGN KEY (camp_id) REFERENCES health_camps(id) ON DELETE CASCADE,
    CONSTRAINT fk_appt_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_appt_doctor FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE SET NULL
);

-- 6. Digital Health Records
CREATE TABLE IF NOT EXISTS health_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    camp_id INT,
    doctor_id INT,
    blood_pressure VARCHAR(25),
    temperature_c DECIMAL(4,1),
    pulse_bpm INT,
    diagnosis TEXT NOT NULL,
    prescription TEXT,
    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rec_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_rec_camp FOREIGN KEY (camp_id) REFERENCES health_camps(id) ON DELETE SET NULL,
    CONSTRAINT fk_rec_doctor FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE SET NULL
);

-- 7. Medicine Inventory
CREATE TABLE IF NOT EXISTS medicines (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(140) NOT NULL UNIQUE,
    category VARCHAR(80) NOT NULL,
    batch_number VARCHAR(60),
    expiry_date DATE,
    quantity_in_stock INT NOT NULL DEFAULT 0,
    reorder_level INT NOT NULL DEFAULT 20,
    unit VARCHAR(30) NOT NULL DEFAULT 'tablets',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- 8. Medicine Distribution & Stock Tracking
CREATE TABLE IF NOT EXISTS medicine_distributions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    medicine_id INT NOT NULL,
    patient_id INT NOT NULL,
    camp_id INT,
    quantity_issued INT NOT NULL,
    distributed_by INT,
    distributed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_dist_med FOREIGN KEY (medicine_id) REFERENCES medicines(id) ON DELETE RESTRICT,
    CONSTRAINT fk_dist_patient FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
    CONSTRAINT fk_dist_camp FOREIGN KEY (camp_id) REFERENCES health_camps(id) ON DELETE SET NULL,
    CONSTRAINT fk_dist_user FOREIGN KEY (distributed_by) REFERENCES users(id) ON DELETE SET NULL
);

-- Sample Doctors
INSERT INTO doctors (full_name, specialization, phone, email, qualification, status) VALUES
('Dr. Ananya Rao', 'General Medicine', '9845011101', 'ananya.rao@healthcamp.org', 'MBBS, MD', 'active'),
('Dr. Karthik Nair', 'Pediatrics', '9845011102', 'karthik.nair@healthcamp.org', 'MBBS, DCH', 'active'),
('Dr. Meera Kulkarni', 'Cardiology', '9845011103', 'meera.k@healthcamp.org', 'MBBS, DM', 'active');

-- Sample Patients
INSERT INTO patients (patient_code, full_name, age, gender, phone, blood_group, address) VALUES
('PT-1001', 'Ramesh Gowda', 54, 'Male', '9900112201', 'O+', 'Bharathinagar, Bengaluru'),
('PT-1002', 'Lakshmi Devi', 38, 'Female', '9900112202', 'A+', 'Cox Town, Bengaluru'),
('PT-1003', 'Arjun Verma', 12, 'Male', '9900112203', 'B+', 'Frazer Town, Bengaluru');

-- Sample Health Camp
INSERT INTO health_camps (title, location, camp_date, start_time, end_time, lead_doctor_id, capacity, status, notes) VALUES
('Ward Health & BP Screening Camp', 'Bharathinagar Community Hall', '2026-12-28', '09:00:00', '14:00:00', 1, 150, 'scheduled', 'Free checkup and essential medicines');

-- Sample Medicines
INSERT INTO medicines (name, category, batch_number, expiry_date, quantity_in_stock, reorder_level, unit) VALUES
('Paracetamol 500mg', 'Analgesic', 'PCM-2026A', '2027-10-31', 400, 50, 'tablets'),
('ORS Sachets', 'Hydration', 'ORS-2026B', '2027-08-15', 120, 30, 'packets'),
('Amlodipine 5mg', 'Antihypertensive', 'AML-2026C', '2027-12-01', 35, 40, 'tablets');