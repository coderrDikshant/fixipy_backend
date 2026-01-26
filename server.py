from fastapi import FastAPI, APIRouter, HTTPException, Depends, Header
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional
import uuid
from datetime import datetime, timezone
import random
import jwt
from passlib.context import CryptContext

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT & Password setup
SECRET_KEY = os.environ['JWT_SECRET']
ALGORITHM = "HS256"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Create the main app
app = FastAPI()
api_router = APIRouter(prefix="/api")

# ============= MODELS =============
class SendOTPRequest(BaseModel):
    phone: str
    user_type: str = "customer"  # customer, technician, admin

class VerifyOTPRequest(BaseModel):
    phone: str
    otp: str
    user_type: str = "customer"
    name: Optional[str] = None

class AuthResponse(BaseModel):
    token: str
    user: dict

class CreateBookingRequest(BaseModel):
    service_type: str  # phone, laptop, pc, appliance
    device_details: str
    issue_description: str
    address: str
    location: dict  # {lat, lng}

class Booking(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    customer_id: str
    customer_name: str
    customer_phone: str
    technician_id: Optional[str] = None
    technician_name: Optional[str] = None
    service_type: str
    device_details: str
    issue_description: str
    address: str
    location: dict
    status: str  # pending, assigned, in_progress, completed, cancelled
    created_at: str
    updated_at: str

class UpdateJobStatusRequest(BaseModel):
    status: str

class UpdateLocationRequest(BaseModel):
    latitude: float
    longitude: float

class CustomerRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    phone: str
    address: str
    latitude: str
    longitude: str
    service_type: str
    device_details: str
    issue_description: str
    created_at: str

class CustomerRequestCreate(BaseModel):
    name: str
    phone: str
    address: str
    latitude: str
    longitude: str
    service_type: str
    device_details: str
    issue_description: str

# Price estimate ranges by service type
PRICE_ESTIMATES = {
    "phone": {"min": 299, "max": 2999, "label": "Phone Repair"},
    "laptop": {"min": 499, "max": 4999, "label": "Laptop Repair"},
    "pc": {"min": 399, "max": 3999, "label": "PC Repair"},
    "appliance": {"min": 599, "max": 5999, "label": "Home Appliance"}
}

# Order status values
ORDER_STATUSES = ["pending", "confirmed", "assigned", "on_the_way", "in_progress", "completed", "cancelled"]

class StatusUpdate(BaseModel):
    status: str
    comment: Optional[str] = None

class VerifyJobOTP(BaseModel):
    otp: str
    action: str  # "start" or "end"

class RepairmanRegister(BaseModel):
    name: str
    phone: str
    email: str
    experience: str
    address: str
    latitude: str
    longitude: str
    aadhaar_number: str
    skills: List[str]

class Repairman(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    phone: str
    email: str
    experience: str
    address: str
    latitude: str
    longitude: str
    aadhaar_number: str
    skills: List[str]
    group_id: Optional[str] = None
    group_name: Optional[str] = None
    created_at: str

class AdminLogin(BaseModel):
    username: str
    password: str

class CreateGroup(BaseModel):
    name: str

class AssignToGroup(BaseModel):
    repairman_id: str
    group_id: str

class RepairmanGroup(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    created_at: str

class ApplyReferralRequest(BaseModel):
    referral_code: str


# ============= CLIENT MODELS =============

class ClientCreate(BaseModel):
    name: str
    phone: str
    address: str


class Client(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    phone: str
    address: str
    created_at: str


class TechnicianApplication(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    role: str  # repairman or developer
    name: str
    phone: str
    email: str
    experience: str
    skills: List[str]
    address: str
    resume: dict
    status: str  # pending, approved, rejected
    created_at: str

class ResumeData(BaseModel):
    filename: str
    content: str
    type: str

class TechnicianApplicationRequest(BaseModel):
    role: str  # repairman or developer
    name: str
    phone: str
    email: str
    experience: str
    skills: List[str]
    address: str
    resume: ResumeData

class UpdateApplicationRequest(BaseModel):
    status: str  # approved, rejected

# ============= AUTH HELPERS =============
def create_access_token(data: dict):
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        return None

async def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    token = authorization.replace("Bearer ", "")
    payload = decode_token(token)
    
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    return payload

# ============= AUTH ROUTES =============
@api_router.post("/auth/send-otp")
async def send_otp(request: SendOTPRequest):
    # Mock OTP - in production, integrate Twilio/Firebase
    otp = "123456"  # Mock OTP for demo
    
    # Store OTP in database (optional for mock)
    await db.otp_store.update_one(
        {"phone": request.phone},
        {"$set": {"otp": otp, "created_at": datetime.now(timezone.utc).isoformat()}},
        upsert=True
    )
    
    return {"success": True, "message": f"OTP sent to {request.phone}", "mock_otp": otp}

@api_router.post("/auth/verify-otp", response_model=AuthResponse)
async def verify_otp(request: VerifyOTPRequest):
    # Mock verification - accept any 6-digit OTP
    if len(request.otp) != 6 or not request.otp.isdigit():
        raise HTTPException(status_code=400, detail="Invalid OTP")
    
    # Check user type and get/create user
    if request.user_type == "customer":
        client = await db.clients.find_one({"phone": request.phone}, {"_id": 0})

        if not client:
            return {
                "requires_profile": True,
                "phone": request.phone
            }

        token = create_access_token({
            "user_id": client["id"],
            "phone": client["phone"],
            "user_type": "customer"
        })

        return {
            "requires_profile": False,
            "token": token,
            "user": client
        }
    
    elif request.user_type == "technician":
        user = await db.repairmen.find_one({"phone": request.phone}, {"_id": 0})
        if not user:
            raise HTTPException(status_code=404, detail="Repairmen not found. Apply first.")
    
    
    elif request.user_type == "admin":
        # Admin users - hardcoded for demo
        if request.phone != "9999999999":
            raise HTTPException(status_code=403, detail="Not authorized as admin")
        user = {
            "id": "admin-001",
            "phone": request.phone,
            "name": "Admin",
            "role": "admin"
        }
    else:
        raise HTTPException(status_code=400, detail="Invalid user type")
    
    # Create token
    token_data = {
        "user_id": user["id"],
        "phone": user["phone"],
        "user_type": request.user_type
    }
    token = create_access_token(token_data)
    
    return AuthResponse(token=token, user=user)

@api_router.post("/clients/create", response_model=AuthResponse)
async def create_client_profile(request: ClientCreate):
    existing = await db.clients.find_one({"phone": request.phone})
    if existing:
        raise HTTPException(status_code=400, detail="Client already exists")

    client_id = str(uuid.uuid4())
    client = {
        "id": client_id,
        "name": request.name,
        "phone": request.phone,
        "address": request.address,
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    await db.clients.insert_one(client)

    token = create_access_token({
        "user_id": client_id,
        "phone": request.phone,
        "user_type": "customer"
    })

    return AuthResponse(token=token, user=client)

@api_router.get("/auth/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    user_type = current_user.get("user_type")
    user_id = current_user.get("user_id")
    
    if user_type == "customer":
         user = await db.clients.find_one({"id": user_id}, {"_id": 0})
    elif user_type == "technician":
         user = await db.technicians.find_one({"id": user_id}, {"_id": 0})
    elif user_type == "admin":
         user = {"id": user_id, "phone": current_user.get("phone"), "role": "admin", "name": "Admin"}
    else:
        raise HTTPException(status_code=404, detail="User not found")
    
    return user

# ============= CUSTOMER ROUTES =============
@api_router.post("/bookings")
async def create_booking(request: CreateBookingRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "customer":
        raise HTTPException(status_code=403, detail="Only customers can create bookings")
    
    # Get customer details
    customer = await db.users.find_one({"id": current_user["user_id"]}, {"_id": 0})
    
    # Find available technician (simple assignment)
    technician = await db.technicians.find_one(
        {"status": "available", "specialization": {"$in": [request.service_type, "all"]}},
        {"_id": 0}
    )
    
    booking_id = str(uuid.uuid4())
    booking = {
        "id": booking_id,
        "customer_id": customer["id"],
        "customer_name": customer["name"],
        "customer_phone": customer["phone"],
        "technician_id": technician["id"] if technician else None,
        "technician_name": technician["name"] if technician else None,
        "service_type": request.service_type,
        "device_details": request.device_details,
        "issue_description": request.issue_description,
        "address": request.address,
        "location": request.location,
        "status": "assigned" if technician else "pending",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.bookings.insert_one(booking)
    
    # Update technician status if assigned
    if technician:
        await db.technicians.update_one(
            {"id": technician["id"]},
            {"$set": {"status": "busy"}}
        )
    
    return booking

@api_router.get("/bookings/my", response_model=List[Booking])
async def get_my_bookings(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "customer":
        raise HTTPException(status_code=403, detail="Only customers can view their bookings")
    
    bookings = await db.bookings.find(
        {"customer_id": current_user["user_id"]},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    
    return bookings

@api_router.get("/bookings/{booking_id}")
async def get_booking_details(booking_id: str, current_user: dict = Depends(get_current_user)):
    booking = await db.bookings.find_one({"id": booking_id}, {"_id": 0})
    
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    
    # Get technician location if assigned
    if booking.get("technician_id"):
        technician = await db.technicians.find_one(
            {"id": booking["technician_id"]},
            {"_id": 0, "current_location": 1, "name": 1, "phone": 1}
        )
        booking["technician_location"] = technician.get("current_location") if technician else None
    
    return booking

@api_router.post("/referrals/apply")
async def apply_referral(request: ApplyReferralRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "customer":
        raise HTTPException(status_code=403, detail="Only customers can apply referrals")
    
    # Check if user already used a referral
    existing_referral = await db.referrals.find_one({"referee_id": current_user["user_id"]})
    if existing_referral:
        raise HTTPException(status_code=400, detail="You have already used a referral code")
    
    # Find referrer
    referrer = await db.users.find_one({"referral_code": request.referral_code}, {"_id": 0})
    if not referrer:
        raise HTTPException(status_code=404, detail="Invalid referral code")
    
    if referrer["id"] == current_user["user_id"]:
        raise HTTPException(status_code=400, detail="Cannot use your own referral code")
    
    # Create referral record
    referral_id = str(uuid.uuid4())
    referral = {
        "id": referral_id,
        "referrer_id": referrer["id"],
        "referee_id": current_user["user_id"],
        "reward_amount": 100,
        "status": "completed",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.referrals.insert_one(referral)
    
    # Add wallet credit to referrer
    await db.users.update_one(
        {"id": referrer["id"]},
        {"$inc": {"wallet_balance": 100}}
    )
    
    # Add wallet transaction
    transaction = {
        "id": str(uuid.uuid4()),
        "user_id": referrer["id"],
        "amount": 100,
        "type": "referral_reward",
        "description": f"Referral reward for {current_user['phone']}",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.wallet_transactions.insert_one(transaction)
    
    return {"success": True, "message": "Referral applied successfully"}

@api_router.get("/wallet")
async def get_wallet(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "customer":
        raise HTTPException(status_code=403, detail="Only customers have wallet")
    
    user = await db.users.find_one({"id": current_user["user_id"]}, {"_id": 0})
    
    return {
        "balance": user.get("wallet_balance", 0),
        "referral_code": user.get("referral_code")
    }

@api_router.get("/wallet/transactions")
async def get_wallet_transactions(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "customer":
        raise HTTPException(status_code=403, detail="Only customers have wallet")
    
    transactions = await db.wallet_transactions.find(
        {"user_id": current_user["user_id"]},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    
    return transactions

# ============= TECHNICIAN ROUTES =============
@api_router.get("/technician/jobs")
async def get_technician_jobs(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "technician":
        raise HTTPException(status_code=403, detail="Only technicians can view jobs")
    
    jobs = await db.bookings.find(
        {"technician_id": current_user["user_id"]},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    
    return jobs

@api_router.put("/technician/jobs/{job_id}/status")
async def update_job_status(job_id: str, request: UpdateJobStatusRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "technician":
        raise HTTPException(status_code=403, detail="Only technicians can update job status")
    
    booking = await db.bookings.find_one({"id": job_id, "technician_id": current_user["user_id"]})
    if not booking:
        raise HTTPException(status_code=404, detail="Job not found")
    
    await db.bookings.update_one(
        {"id": job_id},
        {"$set": {"status": request.status, "updated_at": datetime.now(timezone.utc).isoformat()}}
    )
    
    # Update technician status if job completed
    if request.status == "completed":
        await db.technicians.update_one(
            {"id": current_user["user_id"]},
            {"$set": {"status": "available"}}
        )
    
    return {"success": True, "message": "Job status updated"}

@api_router.post("/technician/location")
async def update_technician_location(request: UpdateLocationRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "technician":
        raise HTTPException(status_code=403, detail="Only technicians can update location")
    
    # Mock location update
    location = {
        "lat": request.latitude,
        "lng": request.longitude,
        "updated_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.technicians.update_one(
        {"id": current_user["user_id"]},
        {"$set": {"current_location": location}}
    )
    
    return {"success": True, "message": "Location updated"}

@api_router.get("/technician/earnings")
async def get_technician_earnings(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "technician":
        raise HTTPException(status_code=403, detail="Only technicians can view earnings")
    
    # Count completed jobs
    completed_jobs = await db.bookings.count_documents({
        "technician_id": current_user["user_id"],
        "status": "completed"
    })
    
    # Mock earnings calculation
    earnings = completed_jobs * 500  # ₹500 per job
    
    return {
        "total_earnings": earnings,
        "completed_jobs": completed_jobs,
        "per_job_rate": 500
    }

# ============= ADMIN ROUTES =============
@api_router.get("/admin/applications")
async def get_technician_applications(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    applications = await db.technician_applications.find(
        {},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    
    return applications

@api_router.put("/admin/applications/{application_id}")
async def update_application_status(application_id: str, request: UpdateApplicationRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    application = await db.technician_applications.find_one({"id": application_id})
    if not application:
        raise HTTPException(status_code=404, detail="Application not found")
    
    # Update application status
    await db.technician_applications.update_one(
        {"id": application_id},
        {"$set": {"status": request.status}}
    )
    
    # If approved, create technician account
    if request.status == "approved":
        technician_id = str(uuid.uuid4())
        technician = {
            "id": technician_id,
            "name": application["name"],
            "phone": application["phone"],
            "email": application["email"],
            "experience": application["experience"],
            "skills": application["skills"],
            "specialization": "all",  # Can repair all types
            "status": "available",
            "current_location": {"lat": 18.5204, "lng": 73.8567},  # Pune coordinates
            "created_at": datetime.now(timezone.utc).isoformat()
        }
        await db.technicians.insert_one(technician)
    
    return {"success": True, "message": f"Application {request.status}"}

@api_router.get("/admin/bookings")
async def get_all_bookings(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    bookings = await db.bookings.find({}, {"_id": 0}).sort("created_at", -1).to_list(200)
    return bookings

@api_router.get("/admin/users")
async def get_all_users(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    users = await db.users.find({}, {"_id": 0}).to_list(500)
    return users

@api_router.get("/admin/technicians")
async def get_all_technicians(current_user: dict = Depends(get_current_user)):
    if current_user.get("user_type") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    technicians = await db.technicians.find({}, {"_id": 0}).to_list(200)
    return technicians

# ============= PUBLIC ROUTES =============
@api_router.post("/apply-technician")
async def apply_as_technician(request: TechnicianApplicationRequest):
    # Check if already applied
    existing = await db.technician_applications.find_one({"phone": request.phone})
    if existing:
        raise HTTPException(status_code=400, detail="You have already applied")
    
    application_id = str(uuid.uuid4())
    application = {
        "id": application_id,
        "role": request.role,
        "name": request.name,
        "phone": request.phone,
        "email": request.email,
        "experience": request.experience,
        "skills": request.skills,
        "address": request.address,
        "resume": {
            "filename": request.resume.filename,
            "content": request.resume.content,
            "type": request.resume.type
        },
        "status": "pending",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.technician_applications.insert_one(application)
    
    return {"success": True, "message": "Application submitted successfully", "application_id": application_id}

# ============= PRICE ESTIMATES =============
@api_router.get("/price-estimates")
async def get_price_estimates():
    """Get price estimate ranges for all service types"""
    return PRICE_ESTIMATES

@api_router.get("/price-estimates/{service_type}")
async def get_price_estimate(service_type: str):
    """Get price estimate range for a specific service type"""
    if service_type not in PRICE_ESTIMATES:
        raise HTTPException(status_code=404, detail="Service type not found")
    return PRICE_ESTIMATES[service_type]

# ============= CUSTOMER REQUESTS =============
@api_router.post("/customer-requests")
async def create_customer_request(request: CustomerRequestCreate):
    request_id = str(uuid.uuid4())
    # Generate 6-digit OTP for job verification
    job_otp = str(random.randint(100000, 999999))
    
    # Get price estimate for the service
    price_estimate = PRICE_ESTIMATES.get(request.service_type, {"min": 500, "max": 5000})
    
    customer_request = {
        "id": request_id,
        "name": request.name,
        "phone": request.phone,
        "address": request.address,
        "latitude": request.latitude,
        "longitude": request.longitude,
        "service_type": request.service_type,
        "device_details": request.device_details,
        "issue_description": request.issue_description,
        "status": "pending",
        "job_otp": job_otp,
        "price_estimate": price_estimate,
        "assigned_repairman_id": None,
        "assigned_repairman_name": None,
        "status_history": [
            {
                "status": "pending",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "comment": "Request submitted by customer"
            }
        ],
        "job_started_at": None,
        "job_completed_at": None,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.customer_requests.insert_one(customer_request)
    
    return {
        "success": True, 
        "message": "Request submitted successfully", 
        "id": request_id,
        "job_otp": job_otp,
        "price_estimate": price_estimate
    }

@api_router.get("/customer-requests")
async def get_customer_requests():
    requests = await db.customer_requests.find({}, {"_id": 0}).sort("created_at", -1).to_list(100)
    return requests

@api_router.get("/customer-requests/{request_id}")
async def get_customer_request(request_id: str):
    """Get a specific customer request by ID"""
    request = await db.customer_requests.find_one({"id": request_id}, {"_id": 0})
    if not request:
        raise HTTPException(status_code=404, detail="Request not found")
    return request

@api_router.get("/track-order/{request_id}")
async def track_order(request_id: str, phone: Optional[str] = None):
    """Track order status - returns order info without OTP for security"""
    request = await db.customer_requests.find_one({"id": request_id}, {"_id": 0})
    if not request:
        raise HTTPException(status_code=404, detail="Order not found")
    
    # Don't expose OTP to everyone - only show if phone matches
    if phone and request.get("phone") == phone:
        return request
    else:
        # Return order info without OTP
        safe_request = {k: v for k, v in request.items() if k != "job_otp"}
        return safe_request

@api_router.get("/track-by-phone/{phone}")
async def track_by_phone(phone: str):
    """Get all orders for a phone number"""
    requests = await db.customer_requests.find(
        {"phone": phone}, 
        {"_id": 0}
    ).sort("created_at", -1).to_list(50)
    return requests

# ============= REPAIRMAN JOB MANAGEMENT =============
@api_router.get("/repairman/{repairman_id}/jobs")
async def get_repairman_jobs(repairman_id: str):
    """Get all jobs assigned to a repairman"""
    jobs = await db.customer_requests.find(
        {"assigned_repairman_id": repairman_id},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    return jobs

@api_router.post("/repairman/{repairman_id}/jobs/{request_id}/verify-otp")
async def verify_job_otp(repairman_id: str, request_id: str, otp_data: VerifyJobOTP):
    """Repairman verifies OTP to start or end a job"""
    # Get the job
    job = await db.customer_requests.find_one({"id": request_id}, {"_id": 0})
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    
    # Verify the repairman is assigned
    if job.get("assigned_repairman_id") != repairman_id:
        raise HTTPException(status_code=403, detail="You are not assigned to this job")
    
    # Verify OTP
    if job.get("job_otp") != otp_data.otp:
        raise HTTPException(status_code=400, detail="Invalid OTP")
    
    if otp_data.action == "start":
        # Start the job
        if job.get("status") not in ["assigned", "on_the_way"]:
            raise HTTPException(status_code=400, detail="Cannot start job in current status")
        
        await db.customer_requests.update_one(
            {"id": request_id},
            {
                "$set": {
                    "status": "in_progress",
                    "job_started_at": datetime.now(timezone.utc).isoformat()
                },
                "$push": {
                    "status_history": {
                        "status": "in_progress",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "comment": "Job started - OTP verified"
                    }
                }
            }
        )
        return {"success": True, "message": "Job started successfully"}
    
    elif otp_data.action == "end":
        # End the job
        if job.get("status") != "in_progress":
            raise HTTPException(status_code=400, detail="Job is not in progress")
        
        await db.customer_requests.update_one(
            {"id": request_id},
            {
                "$set": {
                    "status": "completed",
                    "job_completed_at": datetime.now(timezone.utc).isoformat()
                },
                "$push": {
                    "status_history": {
                        "status": "completed",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "comment": "Job completed - OTP verified"
                    }
                }
            }
        )
        return {"success": True, "message": "Job completed successfully"}
    
    else:
        raise HTTPException(status_code=400, detail="Invalid action. Use 'start' or 'end'")

@api_router.put("/repairman/{repairman_id}/jobs/{request_id}/on-the-way")
async def repairman_on_the_way(repairman_id: str, request_id: str):
    """Repairman indicates they are on the way"""
    job = await db.customer_requests.find_one({"id": request_id}, {"_id": 0})
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    
    if job.get("assigned_repairman_id") != repairman_id:
        raise HTTPException(status_code=403, detail="You are not assigned to this job")
    
    if job.get("status") != "assigned":
        raise HTTPException(status_code=400, detail="Cannot update status - job is not in 'assigned' status")
    
    await db.customer_requests.update_one(
        {"id": request_id},
        {
            "$set": {"status": "on_the_way"},
            "$push": {
                "status_history": {
                    "status": "on_the_way",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "comment": "Repairman is on the way"
                }
            }
        }
    )
    return {"success": True, "message": "Status updated to on the way"}

# ============= REPAIRMAN ROUTES =============
@api_router.post("/repairman-register")
async def register_repairman(request: RepairmanRegister):
    # Check if already registered
    existing = await db.repairmen.find_one({"phone": request.phone})
    if existing:
        raise HTTPException(status_code=400, detail="Phone number already registered")
    
    repairman_id = str(uuid.uuid4())
    repairman = {
        "id": repairman_id,
        "name": request.name,
        "phone": request.phone,
        "email": request.email,
        "experience": request.experience,
        "address": request.address,
        "latitude": request.latitude,
        "longitude": request.longitude,
        "aadhaar_number": request.aadhaar_number,
        "skills": request.skills,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.repairmen.insert_one(repairman)
    
    return {"success": True, "message": "Registration successful", "id": repairman_id}

@api_router.get("/repairman/{repairman_id}")
async def get_repairman(repairman_id: str):
    repairman = await db.repairmen.find_one({"id": repairman_id}, {"_id": 0})
    if not repairman:
        raise HTTPException(status_code=404, detail="Repairman not found")
    return repairman

@api_router.get("/repairmen", response_model=List[Repairman])
async def get_all_repairmen():
    repairmen = await db.repairmen.find({}, {"_id": 0}).sort("created_at", -1).to_list(100)
    return repairmen

@api_router.put("/repairman/{repairman_id}/location")
async def update_repairman_location(repairman_id: str, request: UpdateLocationRequest):
    result = await db.repairmen.update_one(
        {"id": repairman_id},
        {
            "$set": {
                "latitude": str(request.latitude),
                "longitude": str(request.longitude),
                "updated_at": datetime.now(timezone.utc).isoformat()
            }
        }
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Repairman not found")
    
    return {"success": True, "message": "Location updated"}

# ============= ADMIN ROUTES =============
ADMIN_USERNAME = "samyak69"
ADMIN_PASSWORD = "69samyak"

@api_router.post("/admin/login")
async def admin_login(request: AdminLogin):
    if request.username != ADMIN_USERNAME or request.password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Create admin token
    token = create_access_token({
        "user_id": "admin",
        "role": "admin"
    })
    
    return {"token": token, "message": "Login successful"}

async def verify_admin(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    token = authorization.replace("Bearer ", "")
    payload = decode_token(token)
    
    if not payload or payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    
    return payload

# ============= ADMIN ORDER MANAGEMENT =============
@api_router.put("/admin/customer-requests/{request_id}/assign")
async def assign_repairman_to_request(request_id: str, repairman_id: str, admin: dict = Depends(verify_admin)):
    """Assign a repairman to a customer request"""
    # Get repairman details
    repairman = await db.repairmen.find_one({"id": repairman_id}, {"_id": 0})
    if not repairman:
        raise HTTPException(status_code=404, detail="Repairman not found")
    
    # Update the request
    result = await db.customer_requests.update_one(
        {"id": request_id},
        {
            "$set": {
                "status": "assigned",
                "assigned_repairman_id": repairman_id,
                "assigned_repairman_name": repairman["name"]
            },
            "$push": {
                "status_history": {
                    "status": "assigned",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "comment": f"Assigned to {repairman['name']}"
                }
            }
        }
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Request not found")
    
    return {"success": True, "message": f"Assigned to {repairman['name']}"}

@api_router.put("/admin/customer-requests/{request_id}/status")
async def update_request_status(request_id: str, update: StatusUpdate, admin: dict = Depends(verify_admin)):
    """Admin can update status of a request"""
    if update.status not in ORDER_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Valid statuses: {ORDER_STATUSES}")
    
    update_data = {
        "status": update.status
    }
    
    status_history_entry = {
        "status": update.status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "comment": update.comment or f"Status updated to {update.status}"
    }
    
    result = await db.customer_requests.update_one(
        {"id": request_id},
        {
            "$set": update_data,
            "$push": {"status_history": status_history_entry}
        }
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Request not found")
    
    return {"success": True, "message": f"Status updated to {update.status}"}

@api_router.post("/admin/groups")
async def create_group(request: CreateGroup, admin: dict = Depends(verify_admin)):
    group_id = str(uuid.uuid4())
    group = {
        "id": group_id,
        "name": request.name,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.repairman_groups.insert_one(group)
    
    return {"success": True, "message": "Group created", "id": group_id}

@api_router.get("/admin/groups", response_model=List[RepairmanGroup])
async def get_groups(admin: dict = Depends(verify_admin)):
    groups = await db.repairman_groups.find({}, {"_id": 0}).to_list(100)
    return groups

@api_router.post("/admin/assign-to-group")
async def assign_to_group(request: AssignToGroup, admin: dict = Depends(verify_admin)):
    # Get group name
    group = await db.repairman_groups.find_one({"id": request.group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    
    # Update repairman
    result = await db.repairmen.update_one(
        {"id": request.repairman_id},
        {"$set": {
            "group_id": request.group_id,
            "group_name": group["name"]
        }}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Repairman not found")
    
    return {"success": True, "message": "Assigned to group"}

# Include router
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()