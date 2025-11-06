from flask import Flask, render_template, request
from otp_utils import generate_totp, validate_totp, generate_secret

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    generated_otp = None
    validation_result = None
    secret = None

    if request.method == "POST":
        action = request.form.get("action")

        if action == "generate_secret":
            secret = generate_secret()

        elif action == "generate_otp":
            secret = request.form.get("secret")
            if secret:
                generated_otp = generate_totp(secret)

        elif action == "validate_otp":
            secret = request.form.get("secret")
            otp = request.form.get("otp")
            if secret and otp:
                validation_result = validate_totp(secret, otp)

    return render_template(
        "index.html",
        generated_otp=generated_otp,
        validation_result=validation_result,
        secret=secret
    )

if __name__ == "__main__":
    app.run(debug=True)
