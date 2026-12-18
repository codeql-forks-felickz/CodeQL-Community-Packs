// `[AllowAnonymous]` takes precedence over a controller-level `[Authorize]`.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Blog.Controllers
{
    [Authorize]
    [Route("api/accounts")]
    public class AccountsController : Controller
    {
        private readonly UserContext _context = new UserContext();

        // BAD: `[AllowAnonymous]` overrides the controller-level `[Authorize]`, so anyone can
        // delete any account. The stock query treats the controller `[Authorize]` as sufficient.
        [AllowAnonymous]
        [HttpDelete("{id}")]
        public IActionResult DeleteAccount(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _context.Remove(_context.FindUser(id));
            return Ok(null);
        }

        // GOOD: anonymous by design, does not act on an existing resource by ID.
        [AllowAnonymous]
        [HttpPost("signup")]
        public IActionResult CreateAccount([FromBody] BlogUser user)
        {
            _context.Add(user);
            return Ok(null);
        }

        // GOOD: protected by the controller-level `[Authorize]`.
        [HttpDelete("me/{id}")]
        public IActionResult RemoveAccount(int id)
        {
            _context.Remove(_context.FindUser(id));
            return Ok(null);
        }

        // GOOD: the GET action displays a form rather than modifying the account.
        [AllowAnonymous]
        [HttpGet("edit/{id}")]
        public IActionResult EditAccount(int id)
        {
            return View(_context.FindUser(id));
        }

        // BAD: this action also accepts a state-changing request.
        [AllowAnonymous]
        [HttpGet]
        [HttpPost]
        public IActionResult RemoveItem(int id)
        {
            _context.Remove(_context.FindUser(id));
            return Ok(null);
        }

        // GOOD: an expression-bodied action remains protected by the controller.
        [HttpPost]
        public IActionResult AddAccount(BlogUser user) => Ok(user);
    }

    // GOOD: the default authentication requirement also applies to the role-restricted action.
    [Authorize]
    [Authorize(Roles = "Admin")]
    public class AdminController : Controller
    {
        private readonly UserContext _context = new UserContext();

        [HttpPost]
        public IActionResult Ban(int id)
        {
            _context.Remove(_context.FindUser(id));
            return Ok(null);
        }
    }
}
