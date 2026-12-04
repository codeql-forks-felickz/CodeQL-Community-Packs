using System;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Razor;
using Newtonsoft.Json.Linq;
using System.Web.Services;
using System.Web.UI;

public class ErrorController : Controller
{
    public string Plain(Exception error)
    {
        return error.Message; // $ Alert
    }

    public IActionResult Status(Exception error)
    {
        return StatusCode(500, error.Message); // $ Alert
    }

    public IActionResult Anonymous(Exception error)
    {
        return Json(new { detail = error.ToString() }); // $ Alert
    }

    public IActionResult Document(Exception error)
    {
        return Ok(new JObject(new JProperty("detail", error.Message))); // $ Alert
    }

    public IActionResult Result(Exception error)
    {
        return new ObjectResult(error.Message); // $ Alert
    }

    public IActionResult ServerName()
    {
        return Content(Environment.MachineName); // $ Alert
    }

    public IActionResult Safe(Exception error)
    {
        Log(error.ToString());
        return StatusCode(500, "An error occurred.");
    }

    public IActionResult Discarded(Exception error)
    {
        Ok(error.Message);
        var result = new ObjectResult(error.Message);
        Log(result);
        return StatusCode(500);
    }

    private string NotAnAction(Exception error) => error.Message;
    private void Log(object value) { }
}

public class ErrorModel
{
    public Exception Error { get; set; }
    public string Heading { get; set; }
}

public class ExampleView : RazorPage<ErrorModel>
{
    public void Execute()
    {
        Write(Model.Error.StackTrace); // $ Alert
        Write(Model.Heading);
    }
}

public class ErrorEnvelope
{
    public string Detail;
}

public class ExampleService : WebService
{
    [WebMethod]
    public ErrorEnvelope Details(Exception error)
    {
        return new ErrorEnvelope { Detail = error.Message }; // $ Alert
    }

    [WebMethod]
    public ErrorEnvelope Generic(Exception error)
    {
        return new ErrorEnvelope { Detail = "An error occurred." };
    }

    public string NotAWebMethod(Exception error) => error.Message;
}

public class ExamplePage : Page
{
    public void WriteDetails(Exception error)
    {
        Response.Write(error.Message); // $ Alert
    }

    public void ThrowDetails()
    {
        throw new Exception(Environment.UserName); // $ Alert
    }

    public void ThrowVariable()
    {
        var error = new InvalidOperationException(Environment.MachineName); // $ Alert
        throw error;
    }

    public void Caught()
    {
        try
        {
            throw new Exception(Environment.UserName);
        }
        catch (Exception)
        {
        }
    }

    public void Rethrown()
    {
        try
        {
            throw new Exception(Environment.UserName); // $ Alert
        }
        catch
        {
            throw;
        }
    }

    public void Filtered()
    {
        try
        {
            throw new Exception(Environment.UserName); // $ Alert
        }
        catch (Exception) when (ShouldHandle())
        {
        }
    }

    public void FilteredRethrow()
    {
        try
        {
            throw new Exception(Environment.UserName); // $ Alert
        }
        catch (Exception) when (ShouldHandle())
        {
            throw;
        }
        catch (Exception)
        {
        }
    }

    public void FilteredThenHandled()
    {
        try
        {
            throw new Exception(Environment.UserName);
        }
        catch (Exception) when (ShouldHandle())
        {
        }
        catch (Exception)
        {
        }
    }

    public void DifferentCatchType()
    {
        try
        {
            throw new ArgumentException(Environment.MachineName); // $ Alert
        }
        catch (InvalidOperationException)
        {
        }
    }

    public void EarlierUnrelatedRethrow()
    {
        try
        {
            throw new ArgumentException(Environment.UserName);
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception)
        {
        }
    }

    public void Generic()
    {
        throw new Exception("An error occurred.");
    }

    private bool ShouldHandle() => DateTime.UtcNow.Ticks % 2 == 0;
}

public class BackgroundTask
{
    public void Run()
    {
        throw new Exception(Environment.UserName);
    }
}

public class JsonNodeController : Controller
{
    public IActionResult Converted(Exception error)
    {
        return Ok(new JsonArray(error.Message)); // $ Alert
    }

    public IActionResult Created(Exception error)
    {
        return Ok(new JsonArray(JsonValue.Create(error.Message))); // $ Alert
    }

    public IActionResult Discarded(Exception error)
    {
        var value = new JsonArray(JsonValue.Create(error.Message));
        GC.KeepAlive(value);
        return Ok("An error occurred.");
    }
}

public class LegacyMvcController : System.Web.Mvc.Controller
{
    public string Details(Exception error) => error.Message; // $ Alert
}

public class LegacyApiController : System.Web.Http.ApiController
{
    public string Get(Exception error) => error.ToString(); // $ Alert
}

public class ExampleHandler : System.Web.IHttpHandler
{
    public bool IsReusable => false;

    public void ProcessRequest(System.Web.HttpContext context)
    {
        throw new Exception(Environment.UserName); // $ Alert
    }
}

public class ExampleApplication : System.Web.HttpApplication
{
    public void HandleError()
    {
        throw new Exception(Environment.UserName); // $ Alert
    }
}
