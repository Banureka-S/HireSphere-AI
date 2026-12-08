import streamlit as st
import mysql.connector
from mysql.connector import Error
import hashlib
import hmac
import secrets
import re
from datetime import date, datetime

# --------------------------------------------------
# PAGE CONFIG
# --------------------------------------------------
st.set_page_config(
    page_title="HireSphere AI | Placement Trainer",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------
def get_connection():
    try:
        return mysql.connector.connect(
            host=st.secrets["mysql"]["host"],
            user=st.secrets["mysql"]["user"],
            password=st.secrets["mysql"]["password"],
            database=st.secrets["mysql"]["database"],
            port=int(st.secrets["mysql"].get("port", 3306))
        )
    except Exception as e:
        st.error(f"Database connection failed: {e}")
        return None


def ensure_student_columns():
    """Add required columns if they do not already exist."""
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        cursor.execute("SHOW COLUMNS FROM students")
        existing = {row[0].lower() for row in cursor.fetchall()}

        if "date_of_birth" not in existing:
            cursor.execute(
                "ALTER TABLE students ADD COLUMN date_of_birth DATE NULL AFTER name"
            )

        if "course" not in existing:
            cursor.execute(
                "ALTER TABLE students ADD COLUMN course VARCHAR(100) NULL"
            )

        conn.commit()
        cursor.close()
    except Error as e:
        st.error(f"Database table setup error: {e}")
    finally:
        conn.close()


# --------------------------------------------------
# PASSWORD SECURITY
# --------------------------------------------------
def hash_password(password):
    salt = secrets.token_hex(16)
    iterations = 260000
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        iterations
    ).hex()

    return f"pbkdf2_sha256${iterations}${salt}${hashed}"


def verify_password(password, stored_hash):
    try:
        algorithm, iterations, salt, original_hash = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False

        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            int(iterations)
        ).hex()

        return hmac.compare_digest(new_hash, original_hash)
    except Exception:
        return False


# --------------------------------------------------
# VALIDATION
# --------------------------------------------------
def validate_name(name):
    return bool(re.fullmatch(r"[A-Za-z]+(?:[ '-][A-Za-z]+)*", name.strip()))


def validate_email(email):
    return bool(re.fullmatch(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        email.strip()
    ))


def validate_username(username):
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,19}", username.strip()))


def validate_password(password):
    return (
        len(password) >= 8
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"[0-9]", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


def calculate_age(dob):
    today = date.today()
    return today.year - dob.year - (
        (today.month, today.day) < (dob.month, dob.day)
    )


# --------------------------------------------------
# LOGIN HELPERS
# --------------------------------------------------
def get_table_columns(cursor, table):
    cursor.execute(f"SHOW COLUMNS FROM `{table}`")
    return {row[0].lower() for row in cursor.fetchall()}


def login_user(role, login_id, password):
    table = {
        "Student": "students",
        "Faculty": "faculty",
        "Admin": "admins"
    }[role]

    conn = get_connection()
    if not conn:
        return False, "Database connection unavailable."

    try:
        cursor = conn.cursor(dictionary=True)
        columns = get_table_columns(cursor, table)

        if "password_hash" not in columns:
            return False, f"{table} table must contain a password_hash column."

        conditions = []
        values = []

        if "email" in columns:
            conditions.append("email = %s")
            values.append(login_id)

        if "username" in columns:
            conditions.append("username = %s")
            values.append(login_id)

        if not conditions:
            return False, f"No email or username column found in {table}."

        query = (
            f"SELECT * FROM `{table}` WHERE "
            + " OR ".join(conditions)
            + " LIMIT 1"
        )
        cursor.execute(query, tuple(values))
        user = cursor.fetchone()

        if not user:
            return False, "Account not found. Check your login details."

        if not verify_password(password, user["password_hash"]):
            return False, "Incorrect password."

        if role == "Student" and user.get("passing_out_year"):
            try:
                expiry_date = date(int(user["passing_out_year"]), 12, 31)
                if date.today() > expiry_date:
                    return False, "Your student account has expired."
            except (ValueError, TypeError):
                pass

        return True, user

    except Error as e:
        return False, f"Login error: {e}"
    finally:
        conn.close()


# --------------------------------------------------
# STUDENT REGISTRATION
# --------------------------------------------------
def register_student(name, dob, course, current_year,
                     passing_year, email, username, password):

    conn = get_connection()
    if not conn:
        return False, "Database connection unavailable."

    try:
        cursor = conn.cursor(dictionary=True)
        columns = get_table_columns(cursor, "students")

        required = {
            "name", "email", "username",
            "password_hash", "passing_out_year"
        }

        missing = required - columns
        if missing:
            return False, "Missing database columns: " + ", ".join(sorted(missing))

        # Check duplicate email or username
        cursor.execute(
            "SELECT student_id FROM students "
            "WHERE email = %s OR username = %s LIMIT 1",
            (email, username)
        )

        if cursor.fetchone():
            return False, "This email or username is already registered."

        age = calculate_age(dob)

        data = {
            "name": name,
            "date_of_birth": dob,
            "age": age,
            "course": course,
            "current_class": current_year,
            "passing_out_year": passing_year,
            "email": email,
            "username": username,
            "password_hash": hash_password(password)
        }

        # Insert only columns that exist in the current table
        available_data = {
            key: value for key, value in data.items()
            if key in columns
        }

        field_names = ", ".join(f"`{key}`" for key in available_data)
        placeholders = ", ".join(["%s"] * len(available_data))

        query = (
            f"INSERT INTO students ({field_names}) "
            f"VALUES ({placeholders})"
        )

        cursor.execute(query, tuple(available_data.values()))
        conn.commit()

        return True, "Registration completed successfully!"

    except Error as e:
        return False, f"Registration error: {e}"
    finally:
        conn.close()


# --------------------------------------------------
# FUTURISTIC UI CSS
# --------------------------------------------------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;500;600;700;800&family=Inter:wght@300;400;500;600;700;800&display=swap');

:root {
    --bg: #030b08;
    --panel: rgba(10, 30, 23, 0.88);
    --green: #21e6a0;
    --mint: #8cffd0;
    --white: #f2fff8;
    --muted: #91aa9f;
}

html, body, [data-testid="stAppViewContainer"] {
    background:
        radial-gradient(circle at 12% 20%, rgba(16, 120, 77, .20), transparent 30%),
        radial-gradient(circle at 88% 75%, rgba(33, 230, 160, .12), transparent 30%),
        #030b08 !important;
    color: var(--white);
    font-family: 'Inter', sans-serif;
}

[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stSidebar"] {
    display: none;
}

.block-container {
    max-width: 1450px;
    padding-top: 1.2rem;
    padding-bottom: 3rem;
}

.brand {
    font-family: 'Orbitron', sans-serif;
    font-size: 1.45rem;
    font-weight: 800;
    letter-spacing: 2px;
    color: var(--white);
}

.brand span {
    color: var(--green);
    text-shadow: 0 0 18px rgba(33,230,160,.55);
}

.topline {
    color: var(--green);
    letter-spacing: 4px;
    font-size: 11px;
    font-weight: 800;
}

.hero-title {
    font-family: 'Orbitron', sans-serif;
    font-size: clamp(32px, 4.2vw, 58px);
    font-weight: 800;
    line-height: 1.18;
    margin: 15px 0;
    color: #f4fff9;
}

.hero-title span {
    color: var(--green);
    text-shadow: 0 0 25px rgba(33,230,160,.32);
}

.hero-description {
    color: #a7bdb2;
    font-size: 15px;
    line-height: 1.8;
    max-width: 580px;
}

.robot-stage {
    position: relative;
    min-height: 390px;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    border: 1px solid rgba(33,230,160,.18);
    border-radius: 28px;
    background:
        radial-gradient(circle, rgba(33,230,160,.13), transparent 58%),
        linear-gradient(145deg, rgba(11,40,29,.85), rgba(3,12,9,.5));
    box-shadow: 0 0 55px rgba(0, 255, 160, .07),
                inset 0 0 35px rgba(33,230,160,.04);
}

.orbit {
    position: absolute;
    width: 270px;
    height: 270px;
    border: 1px solid rgba(33,230,160,.35);
    border-radius: 50%;
    animation: rotate 14s linear infinite;
}

.orbit.two {
    width: 330px;
    height: 330px;
    border-style: dashed;
    opacity: .55;
    animation-direction: reverse;
    animation-duration: 22s;
}

.orbit.three {
    width: 390px;
    height: 390px;
    opacity: .25;
}

@keyframes rotate {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
}

.robot {
    position: relative;
    width: 190px;
    height: 215px;
    z-index: 2;
    animation: float 3.5s ease-in-out infinite;
}

@keyframes float {
    0%, 100% { transform: translateY(0); }
    50% { transform: translateY(-13px); }
}

.robot-head {
    width: 170px;
    height: 135px;
    margin: auto;
    border: 3px solid #52ffc0;
    border-radius: 48px 48px 38px 38px;
    background: linear-gradient(145deg, #244b3a, #071710 70%);
    box-shadow: 0 0 25px rgba(33,230,160,.38),
                inset 0 0 22px rgba(33,230,160,.14);
    position: relative;
}

.robot-head:before,
.robot-head:after {
    content: "";
    position: absolute;
    top: 52px;
    width: 12px;
    height: 32px;
    border: 2px solid #52ffc0;
    background: #123c2b;
}

.robot-head:before {
    left: -13px;
    border-radius: 8px 0 0 8px;
}

.robot-head:after {
    right: -13px;
    border-radius: 0 8px 8px 0;
}

.robot-eyes {
    display: flex;
    justify-content: center;
    gap: 35px;
    padding-top: 46px;
}

.robot-eye {
    width: 23px;
    height: 13px;
    border-radius: 50%;
    background: #55ffbe;
    box-shadow: 0 0 12px #21e6a0, 0 0 28px #21e6a0;
    animation: blink 4s infinite;
}

@keyframes blink {
    0%, 44%, 48%, 100% { transform: scaleY(1); }
    46% { transform: scaleY(.12); }
}

.robot-mouth {
    width: 42px;
    height: 5px;
    background: #52ffc0;
    border-radius: 8px;
    margin: 25px auto 0;
    box-shadow: 0 0 12px #21e6a0;
}

.robot-neck {
    width: 48px;
    height: 18px;
    margin: auto;
    background: #1a4935;
    border-left: 2px solid #52ffc0;
    border-right: 2px solid #52ffc0;
}

.robot-body {
    width: 125px;
    height: 65px;
    margin: auto;
    border: 2px solid #52ffc0;
    border-radius: 24px 24px 15px 15px;
    background: linear-gradient(145deg, #1d4936, #071710);
    box-shadow: 0 0 20px rgba(33,230,160,.25);
    position: relative;
}

.robot-core {
    width: 25px;
    height: 25px;
    border-radius: 50%;
    background: #42ffb3;
    box-shadow: 0 0 15px #21e6a0, 0 0 30px #21e6a0;
    margin: 18px auto;
}

.robot-status {
    position: absolute;
    bottom: 20px;
    font-family: 'Orbitron', sans-serif;
    color: #8cffd0;
    letter-spacing: 2px;
    font-size: 10px;
    text-align: center;
    width: 100%;
}

.robot-message {
    position: absolute;
    top: 22px;
    right: 20px;
    padding: 9px 13px;
    border: 1px solid rgba(33,230,160,.35);
    border-radius: 12px;
    color: #baffdf;
    background: rgba(5,25,17,.8);
    font-size: 10px;
    letter-spacing: 1px;
}

.feature-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 25px;
}

.feature-chip {
    border: 1px solid rgba(33,230,160,.25);
    background: rgba(33,230,160,.06);
    color: #baffdf;
    padding: 10px 14px;
    border-radius: 30px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .5px;
}

.auth-panel {
    background: linear-gradient(145deg, rgba(13,37,27,.95), rgba(5,17,12,.96));
    border: 1px solid rgba(33,230,160,.25);
    border-radius: 25px;
    padding: 25px 25px 20px;
    box-shadow: 0 18px 60px rgba(0,0,0,.35),
                0 0 35px rgba(33,230,160,.06);
}

.auth-heading {
    font-family: 'Orbitron', sans-serif;
    font-size: 23px;
    font-weight: 800;
    color: #f2fff8;
}

.auth-sub {
    color: #91aa9f;
    font-size: 12px;
    margin: 5px 0 20px;
}

div[data-baseweb="input"] > div,
div[data-baseweb="select"] > div {
    background: #081a12 !important;
    border: 1px solid #28533f !important;
    border-radius: 11px !important;
    color: #f2fff8 !important;
}

input, textarea {
    color: #f2fff8 !important;
}

label, .stMarkdown p {
    color: #d5e9df;
}

div[data-testid="stButton"] button {
    background: linear-gradient(100deg, #12b879, #21e6a0) !important;
    color: #03130c !important;
    border: none !important;
    border-radius: 11px !important;
    font-weight: 800 !important;
    min-height: 45px;
    transition: .25s ease;
}

div[data-testid="stButton"] button:hover {
    box-shadow: 0 0 25px rgba(33,230,160,.35);
    transform: translateY(-2px);
}

div[role="radiogroup"] label {
    background: rgba(33,230,160,.05);
    border: 1px solid rgba(33,230,160,.18);
    border-radius: 10px;
    padding: 8px 12px;
}

.stAlert {
    border-radius: 12px;
}

.footer {
    color: #648477;
    font-size: 10px;
    letter-spacing: 2px;
    text-align: center;
    margin-top: 28px;
}

@media(max-width: 800px) {
    .block-container {
        padding: 1rem .8rem 2rem;
    }
    .robot-stage {
        min-height: 300px;
        margin-bottom: 20px;
    }
    .robot {
        transform: scale(.82);
    }
    .auth-panel {
        padding: 20px 16px;
    }
    .hero-title {
        font-size: 34px;
    }
}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# TOP BRAND
# --------------------------------------------------
st.markdown("""
<div style="display:flex;justify-content:space-between;align-items:center;
            padding:5px 0 25px;">
    <div class="brand">HIRE<span>SPHERE</span> AI</div>
    <div class="topline">NEXT-GEN PLACEMENT TRAINING</div>
</div>
""", unsafe_allow_html=True)


# --------------------------------------------------
# INITIALIZE DATABASE COLUMNS
# --------------------------------------------------
ensure_student_columns()


# --------------------------------------------------
# MAIN LAYOUT
# --------------------------------------------------
left, right = st.columns([1.12, 0.88], gap="large")

with left:
    st.markdown("""
    <div class="topline">YOUR FUTURE STARTS HERE</div>
    <div class="hero-title">
        TRAIN SMART.<br>
        INTERVIEW <span>STRONG.</span><br>
        GET PLACED.
    </div>
    <div class="hero-description">
        Meet your AI-powered placement trainer. Build your skills,
        practise interviews and get ready to step into your career
        with confidence.
    </div>
    <div class="feature-row">
        <div class="feature-chip">✦ AI MOCK INTERVIEW</div>
        <div class="feature-chip">✦ APTITUDE ARENA</div>
        <div class="feature-chip">✦ RESUME ANALYZER</div>
        <div class="feature-chip">✦ CAREER READINESS</div>
    </div>
    <br>
    <div class="robot-stage">
        <div class="orbit"></div>
        <div class="orbit two"></div>
        <div class="orbit three"></div>
        <div class="robot-message">AI INTERVIEWER ONLINE ●</div>
        <div class="robot">
            <div class="robot-head">
                <div class="robot-eyes">
                    <div class="robot-eye"></div>
                    <div class="robot-eye"></div>
                </div>
                <div class="robot-mouth"></div>
            </div>
            <div class="robot-neck"></div>
            <div class="robot-body">
                <div class="robot-core"></div>
            </div>
        </div>
        <div class="robot-status">READY TO INTERVIEW YOU</div>
    </div>
    """, unsafe_allow_html=True)


with right:
    st.markdown('<div class="auth-panel">', unsafe_allow_html=True)

    st.markdown("""
    <div class="auth-heading">WELCOME BACK</div>
    <div class="auth-sub">Your AI-powered career journey begins here.</div>
    """, unsafe_allow_html=True)

    page = st.radio(
        "Choose your access",
        ["LOGIN", "REGISTER"],
        horizontal=True,
        label_visibility="collapsed",
        key="auth_page"
    )

    if page == "LOGIN":
        st.markdown("#### Sign in to your portal")

        role = st.radio(
            "Select your role",
            ["Student", "Faculty", "Admin"],
            horizontal=True,
            key="login_role"
        )

        login_id = st.text_input(
            "Email ID or Username",
            placeholder="Enter your email or username",
            key="login_id"
        )

        login_password = st.text_input(
            "Password",
            type="password",
            placeholder="Enter your password",
            key="login_password"
        )

        if st.button("ACCESS MY PORTAL  →", use_container_width=True):
            if not login_id.strip() or not login_password:
                st.warning("Please enter both login details.")
            else:
                success, result = login_user(
                    role,
                    login_id.strip(),
                    login_password
                )

                if success:
                    st.session_state["logged_in"] = True
                    st.session_state["user_role"] = role
                    st.session_state["user_data"] = result
                    st.success(f"Welcome! {role} login successful.")
                    st.info("Login is connected. Next, we can build your role-based dashboard.")
                else:
                    st.error(result)

        st.caption("Forgot password? Password recovery will be added with email verification.")

    else:
        st.markdown("#### Create your student account")
        st.caption("Enter your details carefully to register.")

        with st.form("student_registration_form"):
            name = st.text_input(
                "Student Name",
                placeholder="Enter your full name"
            )

            dob = st.date_input(
                "Date of Birth",
                value=date(2005, 1, 1),
                min_value=date(1950, 1, 1),
                max_value=date.today(),
                format="DD/MM/YYYY"
            )

            age = calculate_age(dob)
            st.text_input("Age (Automatically calculated)", value=str(age), disabled=True)

            course = st.selectbox(
                "Course",
                [
                    "B.Sc Computer Science",
                    "B.Sc Information Technology",
                    "BCA",
                    "B.Com",
                    "B.Com CA",
                    "BBA",
                    "B.A English",
                    "Other"
                ]
            )

            current_year = st.selectbox(
                "Current Academic Year",
                ["1st Year", "2nd Year", "3rd Year", "4th Year"]
            )

            current_calendar_year = date.today().year
            passing_year_options = list(
                range(current_calendar_year, current_calendar_year + 7)
            )

            passing_year = st.selectbox(
                "Passing Out Year",
                passing_year_options
            )

            email = st.text_input(
                "Email ID",
                placeholder="example@gmail.com"
            )

            username = st.text_input(
                "Choose Username",
                placeholder="4–20 characters"
            )

            password = st.text_input(
                "Create Password",
                type="password",
                placeholder="At least 8 characters"
            )

            confirm_password = st.text_input(
                "Confirm Password",
                type="password",
                placeholder="Re-enter your password"
            )

            submitted = st.form_submit_button(
                "CREATE MY ACCOUNT  →",
                use_container_width=True
            )

            if submitted:
                errors = []

                if not validate_name(name):
                    errors.append("Name must contain letters and valid spaces only.")

                if dob >= date.today():
                    errors.append("Please select a valid date of birth.")

                if age < 15:
                    errors.append("Please check your date of birth.")

                if not validate_email(email):
                    errors.append("Enter a valid email address.")

                if not validate_username(username):
                    errors.append(
                        "Username must be 4–20 characters, start with a letter, "
                        "and contain only letters, numbers or underscore."
                    )

                if not validate_password(password):
                    errors.append(
                        "Password needs 8+ characters, uppercase, lowercase, "
                        "a number and a special character."
                    )

                if password != confirm_password:
                    errors.append("Passwords do not match.")

                if passing_year < current_calendar_year:
                    errors.append("Select a valid passing-out year.")

                if errors:
                    for error in errors:
                        st.error(error)
                else:
                    success, message = register_student(
                        name.strip(),
                        dob,
                        course,
                        current_year,
                        passing_year,
                        email.strip().lower(),
                        username.strip(),
                        password
                    )

                    if success:
                        st.success(message)
                        st.info("You can now go to LOGIN and access your student account.")
                    else:
                        st.error(message)

    st.markdown('</div>', unsafe_allow_html=True)


st.markdown("""
<div class="footer">
    HIRESPHERE AI · INTELLIGENCE MEETS OPPORTUNITY · 2026
</div>
""", unsafe_allow_html=True)