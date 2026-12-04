using System.ServiceModel;
using System.ServiceModel.Web;

[ServiceContract]
public class CounterService
{
    private int count;

    [OperationContract, WebGet]
    public void UpdateCount(int value) { count = value; } // BAD

    [OperationContract, WebInvoke(Method = "GET")]
    public void DeleteEntry() { count = 0; } // BAD

    [OperationContract, WebInvoke(Method = "gEt")]
    public void PlaceItem() { count++; } // BAD

    [OperationContract, WebGet, Microsoft.AspNetCore.Mvc.HttpPut]
    public void Inspect() { count++; } // BAD: conflicting HTTP attributes

    [OperationContract, WebGet]
    public int GetCount() { return count; } // GOOD: read-only

    [OperationContract, WebInvoke(Method = "POST")]
    public void SaveCount(int value) { count = value; } // GOOD: POST

    [OperationContract, WebInvoke]
    public void RemoveEntry() { count = 0; } // GOOD: WebInvoke defaults to POST

    [WebGet]
    public void UpdateWithoutContract(int value) { count = value; } // GOOD: not an operation

    [OperationContract, OtherFramework.WebGet]
    public void DeleteWithOtherAttribute() { count = 0; } // GOOD: not a WCF attribute
}

[ServiceContract]
public interface ICounterService
{
    [OperationContract, WebGet]
    void CancelEntry();

    [OperationContract]
    void SetValue(int value);

    [OperationContract, WebInvoke(Method = "POST")]
    void RemoveValue();
}

public class CounterServiceImplementation : ICounterService
{
    private int count;

    public void CancelEntry() { count = 0; } // BAD: GET on the interface

    [WebGet]
    public void SetValue(int value) { count = value; } // BAD: GET on the implementation

    public void RemoveValue() { count = 0; } // GOOD: POST on the interface
}

public class NotAService
{
    [OperationContract, WebGet]
    public void DeleteEntry() { } // GOOD: no service contract
}
