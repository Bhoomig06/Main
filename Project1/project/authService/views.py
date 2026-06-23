import json
from django.http import JsonResponse
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password
from rest_framework_simplejwt.tokens import RefreshToken
from django.views.decorators.csrf import csrf_exempt
from rest_framework_simplejwt.tokens import RefreshToken



# ---------------- REGISTER ----------------
@csrf_exempt
def register(request):
    try:
        data = json.loads(request.body)
        print(data)
        first_name = data.get("first_name")
        last_name = data.get("last_name")
        email = data.get("email")
        mobile_no = data.get("phone_no")
        password = data.get("password")

        if not email or not password:
            return JsonResponse({
                "error": True,
                "message": "Email and password required"
            })

        if User.objects.filter(email=email).exists():
            return JsonResponse({
                "error": True,
                "message": "User already exists"
            })

        User.objects.create(
            username=email,
            first_name=first_name,
            last_name=last_name,
            email=email,
            password=make_password(password)
        )

        return JsonResponse({
            "error": False,
            "message": "User registered successfully"
        })

    except Exception as e:
        return JsonResponse({
            "error": True,
            "message": str(e)
        })


# ---------------- LOGIN ----------------
@csrf_exempt
def login(request):
    try:
        data = json.loads(request.body)

        email = data.get("email")
        password = data.get("password")

        if not email or not password:
            return JsonResponse({
                "error": True,
                "message": "Email and password required"
            })

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return JsonResponse({
                "error": True,
                "message": "User not found"
            })

        if not user.check_password(password):
            return JsonResponse({
                "error": True,
                "message": "Invalid password"
            })

        refresh = RefreshToken.for_user(user)

        return JsonResponse({
            "error": False,
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh)
        })

    except Exception as e:
        return JsonResponse({
            "error": True,
            "message": str(e)
        })


# ---------------- LOGOUT ----------------
@csrf_exempt
def logout(request):
    try:
        data = json.loads(request.body)
        refresh_token = data.get("refresh_token")

        if not refresh_token:
            return JsonResponse({
                "error": True,
                "message": "Refresh token required"
            })

        token = RefreshToken(refresh_token)
        token.blacklist()

        return JsonResponse({
            "error": False,
            "message": "Logged out successfully"
        })

    except Exception as e:
        return JsonResponse({
            "error": True,
            "message": str(e)
        })

@csrf_exempt
def refresh_token(request):
    try:
        data = json.loads(request.body)
        refresh_token = data.get("refresh_token")

        if not refresh_token:
            return JsonResponse({
                "error": True,
                "message": "refresh_token is required"
            })

        token = RefreshToken(refresh_token)

        return JsonResponse({
            "error": False,
            "access_token": str(token.access_token)
        })

    except Exception as e:
        return JsonResponse({
            "error": True,
            "message": str(e)
        })