using System;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

public class ExampleController : ControllerBase
{
    private readonly ILogger<ExampleController> logger;

    public ExampleController(ILogger<ExampleController> logger)
    {
        this.logger = logger;
    }

    public IActionResult Bad()
    {
        try
        {
            PerformOperation();
            return Ok();
        }
        catch (Exception error)
        {
            return StatusCode(500, error.Message);
        }
    }

    public IActionResult Good()
    {
        try
        {
            PerformOperation();
            return Ok();
        }
        catch (Exception error)
        {
            logger.LogError(error, "The operation failed");
            return StatusCode(500, "An unexpected error occurred.");
        }
    }

    private void PerformOperation() { }
}
