// Only authentication flows are exempt by name; similar words elsewhere are not.
using Microsoft.AspNetCore.Mvc;

namespace NameExemptions
{
    public class Backend
    {
        public void Run(string what) { }
    }

    public class AdminController : Controller
    {
        private readonly Backend _backend = new Backend();

        // BAD: `Reset` does not refer to a credential.
        [HttpPost]
        public IActionResult ResetDatabase() // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _backend.Run("reset");
            return Ok(null);
        }

        // BAD: `Confirm` does not refer to an account.
        [HttpPost]
        public IActionResult ConfirmOrder(int orderId) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _backend.Run("confirm");
            return Ok(null);
        }

        // BAD: deletes a token of a user.
        [HttpPost]
        public IActionResult DeleteUserToken(string name) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _backend.Run("delete");
            return Ok(null);
        }

        // GOOD: credential recovery is reachable anonymously.
        [HttpPost]
        public IActionResult ResetPassword(string email)
        {
            _backend.Run("reset");
            return Ok(null);
        }

        // GOOD: e-mail confirmation is reachable anonymously.
        [HttpPost]
        public IActionResult ConfirmEmail(string code)
        {
            _backend.Run("confirm");
            return Ok(null);
        }

        // GOOD: issuing a token is part of signing in.
        [HttpPost]
        public IActionResult Token(string user)
        {
            _backend.Run("token");
            return Ok(null);
        }

        [HttpPost]
        public IActionResult UpdateCashRegister() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [HttpPost]
        public IActionResult DeleteLoginHistory() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [HttpPost]
        public IActionResult DeleteCallback() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [HttpPost]
        public IActionResult ExternalLoginCallback() => Ok(null);

        [HttpPost]
        public IActionResult TokenAsync() => Ok(null);

        [HttpPost]
        public IActionResult ExternalLoginCallbackAsync() => Ok(null);
    }
}
