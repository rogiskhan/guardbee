"""Exceptions. str(exc) is the reason only; safe_message is the only text meant for the model."""

_DENIED = "This action isn't allowed for your account."


class GuardbeeError(Exception):
    safe_message = _DENIED

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Blocked(GuardbeeError):
    pass


class InvalidToken(GuardbeeError):
    pass


class StoreError(GuardbeeError):
    pass


class StepUpRequired(GuardbeeError):
    safe_message = "This action needs extra verification."

    def __init__(self, tool, call_args, action, challenge_id, capability):
        super().__init__("step_up_required")
        self.tool, self.call_args, self.action = tool, call_args, action
        self.challenge_id, self.capability = challenge_id, capability


class ConfirmationRequired(GuardbeeError):
    safe_message = "Please confirm this action."

    def __init__(self, tool, call_args, confirm_id):
        super().__init__("confirm_required")
        self.tool, self.call_args, self.confirm_id = tool, call_args, confirm_id
