using System;
using System.Web;

public class ArrayIndexGuardRegressions
{
    public void NarrowedIndex(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && (byte)data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void NarrowedUnsignedCasts(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((byte)data < (byte)array.Length)
            array[data] = 42; // $ Alert
    }

    public void ExcessiveUpperBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && data < array.Length + 1)
            array[data] = 42; // $ Alert
    }

    public void NegativeLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= -1 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void StrictNegativeLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data > -2 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void NegativeEarlyReturn(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data < -1 || data >= array.Length)
            return;
        array[data] = 42; // $ Alert
    }

    public void UnsignedLowerBoundOnly(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((uint)data >= 0 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void SignedCastOfUnsignedIndex(HttpRequest req)
    {
        uint data = (uint)int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((int)data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void UncheckedSecondDimension(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int row = 0;
        int[,] array = new int[5, 5];
        if (row >= 0 && row < array.GetLength(0))
            array[row, data] = 42; // $ Alert
    }

    public void WrongDimension(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.GetLength(0))
            array[0, data] = 42; // $ Alert
    }

    public void TotalLengthIsNotDimensionLength(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.Length)
            array[data, 0] = 42; // $ Alert
    }

    public void ReversedUnsignedUpperBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)array.Length > (uint)data)
            array[data] = 42;
    }

    public void ReversedUnsignedEarlyReturn(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)array.Length <= (uint)data)
            return;
        array[data] = 42;
    }

    public void StrictLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if (data > -1 && data < array.Length)
            array[data] = 42;
    }

    public void WidenedIndex(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((long)data >= 0 && (long)data < array.Length)
            array[data] = 42;
    }

    public void FullWidthUnsignedCasts(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((ulong)data < (ulong)array.Length)
            array[data] = 42;
    }

    public void CheckedDimensions(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.GetLength(1))
            array[0, data] = 42;
    }
}
