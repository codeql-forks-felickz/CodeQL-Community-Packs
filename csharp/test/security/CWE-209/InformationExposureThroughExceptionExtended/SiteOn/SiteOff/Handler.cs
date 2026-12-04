using System;
using System.Web.UI;

public class UnprotectedPage : Page
{
    public void Run()
    {
        throw new Exception(Environment.UserName); // $ Alert
    }
}
