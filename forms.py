from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import EqualTo, InputRequired, Length, Regexp


class RegistrationForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda value: value.strip() if value else ""],
        validators=[
            InputRequired(),
            Length(min=3, max=30),
            Regexp(
                r"\A[A-Za-z0-9_]+\Z",
                message="Use letters, numbers, or underscores only.",
            ),
        ],
    )

    password = PasswordField(
        "Password",
        validators=[
            InputRequired(),
            Length(
                min=15,
                max=128,
                message="Use a password between 15 and 128 characters.",
            ),
        ],
    )

    confirm_password = PasswordField(
        "Confirm password",
        validators=[
            InputRequired(),
            EqualTo("password", message="Passwords must match."),
        ],
    )

    submit = SubmitField("Create account")


class LoginForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda value: value.strip() if value else ""],
        validators=[
            InputRequired(),
            Length(min=3, max=30),
        ],
    )

    password = PasswordField(
        "Password",
        validators=[
            InputRequired(),
            Length(max=128),
        ],
    )

    submit = SubmitField("Log in")
